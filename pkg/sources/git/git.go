package git

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	regexp "github.com/wasilibs/go-re2"

	"github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/google/go-github/v67/github"
	"golang.org/x/oauth2"
	"golang.org/x/sync/semaphore"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"

	"github.com/trufflesecurity/trufflehog/v3/pkg/cleantemp"
	"github.com/trufflesecurity/trufflehog/v3/pkg/common"
	"github.com/trufflesecurity/trufflehog/v3/pkg/context"
	"github.com/trufflesecurity/trufflehog/v3/pkg/feature"
	"github.com/trufflesecurity/trufflehog/v3/pkg/gitparse"
	"github.com/trufflesecurity/trufflehog/v3/pkg/handlers"
	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/source_metadatapb"
	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/sourcespb"
	"github.com/trufflesecurity/trufflehog/v3/pkg/sanitizer"
	"github.com/trufflesecurity/trufflehog/v3/pkg/sources"
)

const (
	SourceType = sourcespb.SourceType_SOURCE_TYPE_GIT
	// maxCloneAttempts is the total number of times a clone is attempted when
	// each failure is classified as a transient network or rate-limit error.
	maxCloneAttempts = 3
	// cloneRetryBackoff is the base wait between clone attempts after a
	// transient network error; it is multiplied by the number of failed
	// attempts so far.
	cloneRetryBackoff = 5 * time.Second
	// cloneRateLimitBackoff is the base wait after a clone attempt fails
	// with what looks like a GitHub/GitLab secondary rate limit (bare 403
	// or 429). GitHub's guidance for secondary rate limits is to wait at
	// least a minute before retrying, so this starts well above the
	// network-error backoff and grows per attempt.
	cloneRateLimitBackoff = 60 * time.Second
)

type Source struct {
	name     string
	sourceID sources.SourceID
	jobID    sources.JobID
	verify   bool

	useCustomContentWriter bool
	git                    *Git
	scanOptions            *ScanOptions

	sources.Progress
	conn *sourcespb.Git
}

// WithCustomContentWriter sets the useCustomContentWriter flag on the source.
func (s *Source) WithCustomContentWriter() { s.useCustomContentWriter = true }

// SourceMetadataInfo contains the metadata fields passed to SourceMetadataFunc.
// Using a struct allows adding new fields without breaking existing consumers.
type SourceMetadataInfo struct {
	File                string
	Email               string
	Commit              string
	Timestamp           string
	Repository          string
	RepositoryLocalPath string
	Line                int64
}

// SourceMetadataFunc is a function that maps git source metadata to a protobuf MetaData message.
type SourceMetadataFunc func(info SourceMetadataInfo) *source_metadatapb.MetaData

type Git struct {
	sourceType         sourcespb.SourceType
	sourceName         string
	sourceID           sources.SourceID
	jobID              sources.JobID
	sourceMetadataFunc SourceMetadataFunc
	verify             bool
	metrics            metricsCollector
	concurrency        *semaphore.Weighted
	skipBinaries       bool
	skipArchives       bool
	repoCommitsScanned uint64 // Atomic counter for commits scanned in the current repo

	parser *gitparse.Parser
}

// Config for a Git source.
type Config struct {
	Concurrency        int
	SourceMetadataFunc SourceMetadataFunc

	SourceName   string
	JobID        sources.JobID
	SourceID     sources.SourceID
	SourceType   sourcespb.SourceType
	Verify       bool
	SkipBinaries bool
	SkipArchives bool

	// UseCustomContentWriter indicates whether to use a custom contentWriter.
	// When set to true, the parser will use a custom contentWriter provided through the WithContentWriter option.
	// When false, the parser will use the default buffer (in-memory) contentWriter.
	UseCustomContentWriter bool
	// pass authentication embedded in the repository urls
	AuthInUrl bool
}

// NewGit creates a new Git instance with the provided configuration. The Git instance is used to interact with
// Git repositories.
func NewGit(config *Config) *Git {
	parserOpts := []gitparse.Option{}
	if config.UseCustomContentWriter {
		parserOpts = append(parserOpts, gitparse.UseCustomContentWriter())
	}

	return &Git{
		sourceType:         config.SourceType,
		sourceName:         config.SourceName,
		sourceID:           config.SourceID,
		jobID:              config.JobID,
		sourceMetadataFunc: config.SourceMetadataFunc,
		verify:             config.Verify,
		metrics:            metricsInstance,
		concurrency:        semaphore.NewWeighted(int64(config.Concurrency)),
		skipBinaries:       config.SkipBinaries,
		skipArchives:       config.SkipArchives,
		parser:             gitparse.NewParser(parserOpts...),
	}
}

// Ensure the Source satisfies the interfaces at compile time.
var _ interface {
	sources.Source
	sources.SourceUnitEnumChunker
	sources.SourceUnitUnmarshaller
} = (*Source)(nil)

// Type returns the type of source.
// It is used for matching source types in configuration and job input.
func (s *Source) Type() sourcespb.SourceType {
	return SourceType
}

func (s *Source) SourceID() sources.SourceID {
	return s.sourceID
}

func (s *Source) JobID() sources.JobID {
	return s.jobID
}

// withScanOptions sets the scan options.
func (s *Source) withScanOptions(scanOptions *ScanOptions) {
	s.scanOptions = scanOptions
}

// Init returns an initialized Git source.
func (s *Source) Init(aCtx context.Context, name string, jobId sources.JobID, sourceId sources.SourceID, verify bool, connection *anypb.Any, concurrency int) error {
	s.name = name
	s.sourceID = sourceId
	s.jobID = jobId
	s.verify = verify
	if s.scanOptions == nil {
		s.scanOptions = &ScanOptions{}
	}

	var conn sourcespb.Git
	if err := anypb.UnmarshalTo(connection, &conn, proto.UnmarshalOptions{}); err != nil {
		return fmt.Errorf("error unmarshalling connection: %w", err)
	}

	if uri := conn.GetUri(); uri != "" {
		repoPath, _, err := prepareRepoSinceCommit(aCtx, uri, conn.GetClonePath(), conn.GetBase(), conn.GetTrustLocalGitConfig(), conn.GetBare())
		if err != nil || repoPath == "" {
			return fmt.Errorf("error preparing repo: %w", err)
		}

		conn.Directories = append(conn.Directories, repoPath)
	}

	filter, err := common.FilterFromFiles(conn.IncludePathsFile, conn.ExcludePathsFile)
	if err != nil {
		return fmt.Errorf("error creating filter: %w", err)
	}
	opts := []ScanOption{ScanOptionFilter(filter), ScanOptionLogOptions(new(git.LogOptions))}

	if depth := conn.GetMaxDepth(); depth != 0 {
		opts = append(opts, ScanOptionMaxDepth(depth))
	}
	if base := conn.GetBase(); base != "" {
		opts = append(opts, ScanOptionBaseHash(base))
	}
	if head := conn.GetHead(); head != "" {
		opts = append(opts, ScanOptionHeadCommit(head))
	}
	if globs := conn.GetExcludeGlobs(); globs != "" {
		excludedGlobs := strings.Split(globs, ",")
		opts = append(opts, ScanOptionExcludeGlobs(excludedGlobs))
	}
	if isBare := conn.GetBare(); isBare {
		opts = append(opts, ScanOptionBare(isBare))
	}
	s.withScanOptions(NewScanOptions(opts...))

	s.conn = &conn

	if concurrency == 0 {
		concurrency = runtime.NumCPU()
	}

	if err = CmdCheck(); err != nil {
		return err
	}

	cfg := &Config{
		SourceName:   s.name,
		JobID:        s.jobID,
		SourceID:     s.sourceID,
		SourceType:   s.Type(),
		Verify:       s.verify,
		SkipBinaries: conn.GetSkipBinaries(),
		SkipArchives: conn.GetSkipArchives(),
		Concurrency:  concurrency,
		SourceMetadataFunc: func(info SourceMetadataInfo) *source_metadatapb.MetaData {
			return &source_metadatapb.MetaData{
				Data: &source_metadatapb.MetaData_Git{
					Git: &source_metadatapb.Git{
						Commit:              sanitizer.UTF8(info.Commit),
						File:                sanitizer.UTF8(info.File),
						Email:               sanitizer.UTF8(info.Email),
						Repository:          sanitizer.UTF8(info.Repository),
						Timestamp:           sanitizer.UTF8(info.Timestamp),
						Line:                info.Line,
						RepositoryLocalPath: sanitizer.UTF8(info.RepositoryLocalPath),
					},
				},
			}
		},
		UseCustomContentWriter: s.useCustomContentWriter,
	}
	s.git = NewGit(cfg)

	// log the config choices so support can see how the source was set up
	// only counts and flags, never URLs or credentials
	aCtx.Logger().V(1).Info("git source initialized",
		"repo_count", len(conn.GetRepositories()),
		"dir_count", len(conn.GetDirectories()),
		"auth_type", fmt.Sprintf("%T", conn.GetCredential()),
		"base", conn.GetBase(),
		"head", conn.GetHead(),
		"max_depth", conn.GetMaxDepth(),
		"bare", conn.GetBare(),
		"skip_binaries", conn.GetSkipBinaries(),
		"skip_archives", conn.GetSkipArchives(),
		"has_include_filter", conn.GetIncludePathsFile() != "",
		"has_exclude_filter", conn.GetExcludePathsFile() != "",
		"has_exclude_globs", conn.GetExcludeGlobs() != "",
	)
	return nil
}

// Chunks emits chunks of bytes over a channel.
func (s *Source) Chunks(ctx context.Context, chunksChan chan *sources.Chunk, _ ...sources.ChunkingTarget) error {
	reporter := sources.ChanReporter{Ch: chunksChan}
	if err := s.scanRepos(ctx, reporter); err != nil {
		return err
	}

	if err := s.scanDirs(ctx, reporter); err != nil {
		return err
	}

	totalRepos := len(s.conn.Repositories) + len(s.conn.Directories)
	ctx.Logger().V(1).Info("Git source finished scanning", "repo_count", totalRepos)
	s.SetProgressComplete(
		totalRepos, totalRepos,
		fmt.Sprintf("Completed scanning source %s", s.name), "",
	)
	return nil
}

// scanRepos scans the configured repositories in s.conn.Repositories.
func (s *Source) scanRepos(ctx context.Context, reporter sources.ChunkReporter) error {
	if len(s.conn.Repositories) == 0 {
		return nil
	}

	totalRepos := len(s.conn.Repositories) + len(s.conn.Directories)
	for i, repoURI := range s.conn.Repositories {
		s.SetProgressComplete(i, totalRepos, fmt.Sprintf("Repo: %s", repoURI), "")

		if len(repoURI) == 0 {
			continue
		}

		if err := s.scanRepo(ctx, repoURI, reporter); err != nil {
			ctx.Logger().Error(err, "error scanning repository", "repo", repoURI)
			continue
		}
	}

	return nil
}

// scanRepo scans a single provided repository.
func (s *Source) scanRepo(ctx context.Context, repoURI string, reporter sources.ChunkReporter) error {
	var cloneFunc func() (string, *git.Repository, error)
	switch cred := s.conn.GetCredential().(type) {
	case *sourcespb.Git_BasicAuth:
		cloneFunc = func() (string, *git.Repository, error) {
			user := cred.BasicAuth.Username
			token := cred.BasicAuth.Password
			return CloneRepoUsingToken(ctx, token, repoURI, s.conn.GetClonePath(), user, true)
		}
	case *sourcespb.Git_Unauthenticated:
		cloneFunc = func() (string, *git.Repository, error) {
			return CloneRepoUsingUnauthenticated(ctx, repoURI, s.conn.GetClonePath())
		}
	case *sourcespb.Git_SshAuth:
		cloneFunc = func() (string, *git.Repository, error) {
			return CloneRepoUsingSSH(ctx, repoURI)
		}
	default:
		return errors.New("invalid connection type for git source")
	}

	err := func() error {
		path, repo, err := cloneFunc()
		// remove the directory only if it was created as a temporary path, or if it is a clone path and --no-cleanup is not set.
		// if legacy JSON is enabled, don't remove the directory because we need it for outputting legacy JSON.
		if !s.conn.GetPrintLegacyJson() {
			if strings.HasPrefix(path, filepath.Join(os.TempDir(), "trufflehog")) || (!s.conn.GetNoCleanup() && s.conn.GetClonePath() != "") {
				defer func() { _ = os.RemoveAll(path) }()
			}
		}

		if err != nil {
			return err
		}
		return s.git.ScanRepo(ctx, repo, path, s.scanOptions, reporter)
	}()
	if err != nil {
		return reporter.ChunkErr(ctx, err)
	}
	return nil
}

// scanDirs scans the configured directories in s.conn.Directories.
func (s *Source) scanDirs(ctx context.Context, reporter sources.ChunkReporter) error {
	totalRepos := len(s.conn.Repositories) + len(s.conn.Directories)
	for i, gitDir := range s.conn.Directories {
		s.SetProgressComplete(len(s.conn.Repositories)+i, totalRepos, fmt.Sprintf("Repo: %s", gitDir), "")

		if len(gitDir) == 0 {
			continue
		}

		if err := s.scanDir(ctx, gitDir, reporter); err != nil {
			ctx.Logger().Error(err, "error scanning repository", "repo", gitDir)
			continue
		}
	}
	return nil
}

// scanDir scans a single provided directory.
func (s *Source) scanDir(ctx context.Context, gitDir string, reporter sources.ChunkReporter) error {
	if !s.scanOptions.Bare && strings.HasSuffix(gitDir, "git") {
		// TODO: Figure out why we skip directories ending in "git".
		ctx.Logger().V(4).Info("skipping directory", "path", gitDir, "reason", "non-bare directory name ends in git")
		return nil
	}

	if _, err := os.Stat(gitDir); os.IsNotExist(err) {
		return fmt.Errorf("directory does not exist: %s", gitDir)
	}

	repo, err := RepoFromPath(gitDir)
	if err != nil {
		return reporter.ChunkErr(ctx, err)
	}

	err = func() error {
		// remove the directory only if it was created as a temporary path, or if it is a clone path and --no-cleanup is not set.
		// if legacy JSON is enabled, don't remove the directory because we need it for outputting legacy JSON.
		if !s.conn.GetPrintLegacyJson() {
			if strings.HasPrefix(gitDir, filepath.Join(os.TempDir(), "trufflehog")) || (!s.conn.GetNoCleanup() && s.conn.GetClonePath() != "") {
				defer func() { _ = os.RemoveAll(gitDir) }()
			}
		}

		return s.git.ScanRepo(ctx, repo, gitDir, s.scanOptions, reporter)
	}()
	if err != nil {
		return reporter.ChunkErr(ctx, err)
	}
	return nil
}

// RepoFromPath opens a git repository from a given path.
// If the repository is bare (--mirror or --bare), the directory referenced by the path variable
// will contain the contents of the git directory (ex: path/HEAD, path/config, etc.). In this case,
// detectDotGit and enableDotGitCommonDir need to be false.
// Otherwise, they need to be true so git can find the git directory (path/.git)
//
// See: https://git-scm.com/docs/gitrepository-layout#_description
func RepoFromPath(path string) (*git.Repository, error) {
	isBare := isRepoBare(path)
	options := &git.PlainOpenOptions{}
	if !isBare {
		options.DetectDotGit = true
		options.EnableDotGitCommonDir = true
	}
	return git.PlainOpenWithOptions(path, options)
}

func CleanOnError(err *error, path string) {
	if *err != nil {
		_ = os.RemoveAll(path)
	}
}

func GitURLParse(gitURL string) (*url.URL, error) {
	parsedURL, originalError := url.Parse(gitURL)
	if originalError != nil {
		var err error
		gitURLBytes := []byte("ssh://" + gitURL)
		colonIndex := bytes.LastIndex(gitURLBytes, []byte(":"))
		gitURLBytes[colonIndex] = byte('/')
		parsedURL, err = url.Parse(string(gitURLBytes))
		if err != nil {
			return nil, originalError
		}
	}

	return parsedURL, nil
}

// normalizeFileURI converts relative file URIs to absolute paths.
// This ensures that file:// URIs work correctly with git clone operations.
func normalizeFileURI(uri *url.URL) (*url.URL, error) {
	if uri.Scheme != "file" {
		return uri, nil
	}

	var rawPath string
	if uri.Host != "" {
		// Handle cases like file://. or file://./relative/path
		if uri.Path == "" {
			rawPath = uri.Host
		} else {
			rawPath = filepath.Join(uri.Host, uri.Path)
		}
	} else {
		// Handle cases like file:///absolute/path
		rawPath = uri.Path
	}

	absPath, err := filepath.Abs(rawPath)
	if err != nil {
		return nil, fmt.Errorf("failed to resolve absolute path for %q: %w", rawPath, err)
	}

	// Convert to forward slashes (for Windows compatibility)
	normalizedPath := filepath.ToSlash(absPath)

	normalizedURI := &url.URL{
		Scheme: "file",
		Path:   normalizedPath,
	}

	return normalizedURI, nil
}

type cloneParams struct {
	userInfo  *url.Userinfo
	gitURL    string
	args      []string
	clonePath string
	authInUrl bool
	timeout   time.Duration
}

// CloneRepo orchestrates the cloning of a given Git repository, returning its local path
// and a git.Repository object for further operations. The function sets up error handling
// infrastructure, ensuring that any encountered errors trigger a cleanup of resources.
// The core cloning logic is delegated to a nested function, which returns errors to the
// outer function for centralized error handling and cleanup.
//
// Failures classified as transient network errors (e.g. a connection reset
// mid-transfer) or as a secondary rate limit (a bare 403 or 429 from the
// remote) are retried up to maxCloneAttempts times, each attempt starting
// from a fresh clone directory. All other failures, including clone
// timeouts (see feature.GitCloneTimeoutDuration), are returned immediately.
func CloneRepo(ctx context.Context, userInfo *url.Userinfo, gitURL string, clonePath string, authInUrl bool, args ...string) (string, *git.Repository, error) {
	timeout := time.Duration(feature.GitCloneTimeoutDuration.Load())

	var path string
	var repo *git.Repository
	var err error
	for attempt := 1; attempt <= maxCloneAttempts; attempt++ {
		// Each attempt starts from a fresh clone directory.
		path, err = createClonePath(gitURL, clonePath)
		if err != nil {
			return "", nil, err
		}

		repo, err = executeClone(ctx, cloneParams{userInfo, gitURL, args, path, authInUrl, timeout})
		if err == nil {
			return path, repo, nil
		}

		if attempt >= maxCloneAttempts || !isRetryableCloneError(err) || common.IsDone(ctx) {
			// DO NOT FORGET TO CLEAN UP THE CLONE PATH HERE!!
			// If we don't, we'll end up with a bunch of orphaned directories in the temp dir.
			CleanOnError(&err, path)

			// Note: We don't need to record the clone failure here as it's already
			// recorded in executeClone when the error occurs
			return "", nil, err
		}

		// Discard the partial clone; the next iteration recreates a fresh directory.
		if rmErr := os.RemoveAll(path); rmErr != nil {
			return "", nil, fmt.Errorf("failed to clean clone path for retry: %w (original clone error: %w)", rmErr, err)
		}

		delay := cloneRetryDelay(err, attempt)
		ctx.Logger().Info("git clone interrupted; retrying",
			"attempt", attempt,
			"max_attempts", maxCloneAttempts,
			"delay", delay.String(),
			"error", err.Error(),
		)
		select {
		case <-ctx.Done():
			return "", nil, ctx.Err()
		case <-time.After(delay):
		}
	}

	return "", nil, err
}

// isRetryableCloneError reports whether a clone failure looks like a
// transient condition (a network interruption, e.g. a connection reset
// mid-transfer, or a secondary rate limit) rather than a permanent
// condition like an auth or permission error.
func isRetryableCloneError(err error) bool {
	if err == nil {
		return false
	}
	switch ClassifyCloneError(err.Error()) {
	case cloneFailureNetwork, cloneFailureRateLimit:
		return true
	default:
		return false
	}
}

// cloneRetryDelay returns how long to wait before the next clone attempt,
// scaled by the failure class: rate-limit errors back off much more slowly
// than transient network errors, since GitHub/GitLab secondary rate limits
// take on the order of a minute or more to clear.
func cloneRetryDelay(err error, attempt int) time.Duration {
	if ClassifyCloneError(err.Error()) == cloneFailureRateLimit {
		return cloneRateLimitBackoff * time.Duration(attempt)
	}
	return cloneRetryBackoff * time.Duration(attempt)
}

// createClonePath creates the directory a repository will be cloned into and
// returns its path. When clonePath is set (the --clone-path flag), the
// directory is <clonePath>/trufflehog-<repo-name>-<random> with permissions
// 0755; otherwise a fresh temporary directory (0700, per os.MkdirTemp) is
// created in the system temp path. It is called both before the first clone
// attempt and to replace the directory between retries.
//
// Every call returns a directory of its own. Naming it after the URL's last
// segment alone collides for same-named repos in different groups, and for
// the same repo cloned twice, which lets concurrent workers clone into and
// delete each other's directories.
func createClonePath(gitURL, clonePath string) (string, error) {
	if clonePath == "" {
		path, err := cleantemp.MkdirTemp()
		if err != nil {
			return "", fmt.Errorf("failed to create temporary clone path: %w", err)
		}
		return path, nil
	}

	if err := os.MkdirAll(clonePath, 0o755); err != nil {
		return "", fmt.Errorf("failed to create clone path %s: %w", clonePath, err)
	}

	// The trufflehog- prefix is what cleantemp.CleanTempDirsForLegacyJSON
	// sweeps, so it has to survive; the repo name is kept for readability
	// under --no-cleanup.
	slug := strings.TrimSuffix(filepath.Base(gitURL), gitDirName)
	path, err := os.MkdirTemp(clonePath, "trufflehog-"+slug+"-")
	if err != nil {
		return "", fmt.Errorf("failed to create clone path in %s: %w", clonePath, err)
	}

	// os.MkdirTemp creates 0700; --clone-path directories are 0755.
	if err := os.Chmod(path, 0o755); err != nil {
		return "", fmt.Errorf("failed to set permissions on clone path %s: %w", path, err)
	}
	return path, nil
}

// cmdWaitDelay is how long a cancelled git command waits for git, and any
// children holding its output pipes open, to exit before it returns anyway.
const cmdWaitDelay = 5 * time.Second

// executeClone prepares the Git URL, constructs, and executes the git clone command using the provided
// clonePath. It then opens the cloned repository, returning a git.Repository object.
func executeClone(ctx context.Context, params cloneParams) (*git.Repository, error) {
	start := time.Now()

	cloneURL, err := GitURLParse(params.gitURL)
	if err != nil {
		return nil, err
	}

	var gitArgs []string

	if params.authInUrl {
		if cloneURL.User == nil {
			cloneURL.User = params.userInfo
		}
	} else { // default
		cloneURL.User = nil // remove user information from the url

		pass, ok := params.userInfo.Password()
		if ok {
			/*
				Sources:
					- https://medium.com/%40szpytfire/authenticating-with-github-via-a-personal-access-token-7c639a979eb3
					- https://trinhngocthuyen.com/posts/tech/50-shades-of-git-remotes-and-authentication/#using-httpextraheader-config
			*/
			authHeader := base64.StdEncoding.EncodeToString(fmt.Appendf([]byte(""), "%s:%s", params.userInfo.Username(), pass))
			gitArgs = append(gitArgs, "-c", fmt.Sprintf("http.extraHeader=Authorization: Basic %s", authHeader))
		}
	}

	gitArgs = append(gitArgs, "clone")
	if feature.UseGitMirror.Load() && cloneURL.Scheme != "file" {
		gitArgs = append(gitArgs, "--mirror")
	} else {
		if !feature.SkipAdditionalRefs.Load() {
			gitArgs = append(gitArgs,
				"-c",
				"remote.origin.fetch=+refs/*:refs/remotes/origin/*")
		}
	}

	var cancel context.CancelFunc
	if params.timeout > 0 {
		ctx, cancel = context.WithTimeout(ctx, params.timeout)
		defer cancel()
	}

	gitArgs = append(gitArgs, "--quiet")
	gitArgs = append(gitArgs, params.args...)
	gitArgs = append(gitArgs, cloneURL.String(), params.clonePath)
	cloneCmd := exec.CommandContext(ctx, "git", gitArgs...)
	// cancelling kills only the parent git process. Its children, like
	// index-pack and git-remote-https, can keep the output pipe open, so
	// don't wait for them past cmdWaitDelay.
	cloneCmd.WaitDelay = cmdWaitDelay

	// the parse error from stripPassword contains the raw URL, which can hold
	// a password, so only log that stripping failed, not the error itself
	safeURL, urlPassword, err := stripPassword(params.gitURL)
	if err != nil {
		ctx.Logger().V(4).Info("could not strip password from git url; repo field left empty")
	}
	ctx = context.WithValues(ctx,
		"subcommand", "git clone",
		"repo", safeURL,
		"path", params.clonePath,
		"args", params.args,
	)

	ctx.Logger().V(2).Info("executing git clone command")
	outputBytes, err := cloneCmd.CombinedOutput()

	// hide passwords from the git output before it is logged or returned
	// the password can be inside the url, or passed in separately and added
	// to the url above when authInUrl is set
	userInfoPassword, _ := params.userInfo.Password()
	output := redactPasswords(string(outputBytes), urlPassword, userInfoPassword)

	if err != nil {
		err = fmt.Errorf("error executing git clone: %w, %s", err, output)
	}
	ctx.Logger().V(5).Info("git subcommand finished", "output", output, "duration", time.Since(start).String())

	if common.IsDone(ctx) {
		return nil, fmt.Errorf("git clone timed out (after %s)", time.Since(start))
	} else if cloneCmd.ProcessState == nil {
		return nil, fmt.Errorf("clone command exited with no output")
	} else if cloneCmd.ProcessState.ExitCode() != 0 {
		failureReason := ClassifyCloneError(output)
		exitCode := cloneCmd.ProcessState.ExitCode()
		// the error is returned and logged by the caller; this line only adds
		// how the failure was classified, which decides if it is retried
		ctx.Logger().V(4).Info("git clone attempt failed", "failure_reason", failureReason, "exit_code", exitCode)
		metricsInstance.RecordCloneOperation(statusFailure, failureReason, exitCode)
		return nil, fmt.Errorf("could not clone repo: %s, %w", safeURL, err)
	}

	repo, err := RepoFromPath(params.clonePath)
	if err != nil {
		return nil, fmt.Errorf("could not open cloned repo: %w", err)
	}
	ctx.Logger().V(2).Info("successfully cloned repo", "time_seconds", time.Since(start).Seconds())

	metricsInstance.RecordCloneOperation(statusSuccess, cloneSuccess, 0)

	return repo, nil
}

// redactPasswords replaces each password in output with "<secret>".
// Git gets the password inside the clone URL, where Go percent-encodes it
// (a "/" becomes "%2F"), so if git prints the URL we have to hide that form too.
// The encoded form is built the same way Go builds the clone URL.
func redactPasswords(output string, passwords ...string) string {
	for _, password := range passwords {
		if password == "" {
			continue
		}
		encoded := strings.TrimPrefix(url.UserPassword("", password).String(), ":")
		output = strings.ReplaceAll(output, password, "<secret>")
		output = strings.ReplaceAll(output, encoded, "<secret>")
	}
	return output
}

// PingRepoUsingToken executes git ls-remote on a repo and returns any error that occurs. It can be used to validate
// that a repo actually exists and is reachable.
//
// Pinging using other authentication methods is only unimplemented because there's been no pressing need for it yet.
func PingRepoUsingToken(ctx context.Context, token, gitUrl, user string) error {
	if err := CmdCheck(); err != nil {
		return err
	}
	lsUrl, err := GitURLParse(gitUrl)
	if err != nil {
		return err
	}
	if lsUrl.User == nil {
		lsUrl.User = url.UserPassword(user, token)
	}

	// We don't actually care about any refs on the remote, we just care whether can can list them at all. So we query
	// only for a ref that we know won't exist to minimize the search time on the remote. (By default, ls-remote exits
	// with 0 even if it doesn't find any matching refs.)
	fakeRef := "TRUFFLEHOG_CHECK_GIT_REMOTE_URL_REACHABILITY"
	gitArgs := []string{"ls-remote", lsUrl.String(), "--quiet", fakeRef}
	cmd := exec.Command("git", gitArgs...)
	output, err := cmd.CombinedOutput()
	if err != nil {
		// Record the ping failure with the appropriate reason and exit code
		failureReason := ClassifyCloneError(string(output))
		exitCode := 0
		if cmd.ProcessState != nil {
			exitCode = cmd.ProcessState.ExitCode()
		}
		metricsInstance.RecordCloneOperation(statusFailure, failureReason, exitCode)
	}

	return err
}

// CloneRepoUsingToken clones a repo using a provided token.
func CloneRepoUsingToken(ctx context.Context, token, gitUrl, clonePath, user string, authInUrl bool, args ...string) (string, *git.Repository, error) {
	userInfo := url.UserPassword(user, token)
	return CloneRepo(ctx, userInfo, gitUrl, clonePath, authInUrl, args...)
}

// CloneRepoUsingUnauthenticated clones a repo with no authentication required.
func CloneRepoUsingUnauthenticated(ctx context.Context, url, clonePath string, args ...string) (string, *git.Repository, error) {
	return CloneRepo(ctx, nil, url, clonePath, false, args...)
}

// CloneRepoUsingSSH clones a repo using SSH.
func CloneRepoUsingSSH(ctx context.Context, gitURL string, args ...string) (string, *git.Repository, error) {
	if isCodeCommitURL(gitURL) {
		return CloneRepo(ctx, nil, gitURL, "", true, args...)
	}

	userInfo := url.User("git")
	return CloneRepo(ctx, userInfo, gitURL, "", true, args...)
}

var codeCommitRE = regexp.MustCompile(`ssh://git-codecommit\.[\w-]+\.amazonaws\.com`)

func isCodeCommitURL(gitURL string) bool { return codeCommitRE.MatchString(gitURL) }

// CommitsScanned returns the number of commits scanned
func (s *Git) CommitsScanned() uint64 {
	return atomic.LoadUint64(&s.repoCommitsScanned)
}

const gitDirName = ".git"

// resolveGitDir resolves the actual git directory path for a repository.
// In a regular repository, .git is a directory containing the git data.
// In a git worktree, .git is a file containing a "gitdir: <path>" reference
// to the actual git directory location.
// This function handles both cases and returns the path to the actual git directory.
func resolveGitDir(repoPath string) (string, error) {
	gitPath := filepath.Join(repoPath, gitDirName)

	info, err := os.Stat(gitPath)
	if err != nil {
		return "", fmt.Errorf("failed to stat .git: %w", err)
	}

	// If .git is a directory, return it directly
	if info.IsDir() {
		return gitPath, nil
	}

	// .git is a file (worktree) - read and parse the gitdir reference
	content, err := os.ReadFile(gitPath)
	if err != nil {
		return "", fmt.Errorf("failed to read .git file: %w", err)
	}

	// Parse "gitdir: <path>" format
	line := strings.TrimSpace(string(content))
	const gitdirPrefix = "gitdir: "
	if !strings.HasPrefix(line, gitdirPrefix) {
		return "", fmt.Errorf("invalid .git file format: expected 'gitdir: <path>', got %q", line)
	}

	gitdirPath := strings.TrimPrefix(line, gitdirPrefix)

	// The path may be relative to the worktree directory
	if !filepath.IsAbs(gitdirPath) {
		gitdirPath = filepath.Join(repoPath, gitdirPath)
	}

	// Clean the path to resolve any ".." components
	gitdirPath = filepath.Clean(gitdirPath)

	return gitdirPath, nil
}

// getGitDir returns the likely path of the ".git" directory.
// If the repository is bare, it will be at the top-level; otherwise, it
// exists in the ".git" directory at the root of the working tree.
//
// See: https://git-scm.com/docs/gitrepository-layout#_description
func getGitDir(path string) string {
	isBare := isRepoBare(path)
	if isBare {
		return path
	} else {
		return filepath.Join(path, gitDirName)
	}
}

// ScanTags scans the messages and taggers of annotated tags. git log visits
// only commits, so a secret written into an annotated tag message (for
// example release notes pasted into `git tag -a -m`) never reaches the
// scanner unless tag objects are read separately. Lightweight tags point
// straight at a commit and carry no message, so they are skipped.
func (s *Git) ScanTags(ctx context.Context, repo *git.Repository, path string, reporter sources.ChunkReporter) error {
	remoteURL := GetSafeRemoteURL(repo, "origin")

	// %(*objectname) peels an annotated tag to the commit it points at; it is
	// empty for anything else.
	cmd := exec.CommandContext(ctx, "git", "-C", path, "for-each-ref", "refs/tags", "--format=%(objecttype) %(refname:strip=2) %(objectname) %(*objectname)")
	// Replace the process environment so a foreign GIT_DIR cannot redirect
	// this lookup, in sync with gitparse.prepGitArgs.
	cmd.Env = tagScanEnv(path)
	out, err := cmd.Output()
	if err != nil {
		return err
	}

	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.SplitN(line, " ", 4)
		if len(fields) != 4 || fields[0] != "tag" {
			continue
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := s.scanTag(ctx, path, remoteURL, fields[1], fields[2], fields[3], reporter); err != nil {
			ctx.Logger().Error(err, "error scanning tag message", "tag", fields[1])
		}
	}
	return nil
}

// tagScanEnv returns the restricted environment for the tag git commands: only
// the target repo's git directory, plus the object-store overrides pre-receive
// hooks need, so a GIT_DIR in trufflehog's own environment cannot redirect the
// commands to another repository. In sync with gitparse.prepGitArgs.
func tagScanEnv(path string) []string {
	absPath, err := filepath.Abs(path)
	if err != nil {
		return nil
	}
	if !isRepoBare(path) {
		return []string{"GIT_DIR=" + filepath.Join(absPath, gitDirName)}
	}
	env := []string{"GIT_DIR=" + absPath}
	for _, key := range []string{"GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES"} {
		if value := os.Getenv(key); value != "" {
			env = append(env, key+"="+value)
		}
	}
	return env
}

// scanTag reads one annotated tag object and chunks its message and tagger.
// The metadata's commit is the commit the tag points at, so provider links
// built from it resolve; the chunk data names the tag so a tag finding can be
// told apart from a commit finding.
func (s *Git) scanTag(ctx context.Context, path string, remoteURL string, tagName string, objectName string, targetCommit string, reporter sources.ChunkReporter) error {
	cmd := exec.CommandContext(ctx, "git", "-C", path, "cat-file", "tag", objectName)
	cmd.Env = tagScanEnv(path)
	out, err := cmd.Output()
	if err != nil {
		return err
	}

	var tagger, email, when string
	message := string(out)
	if idx := strings.Index(message, "\n\n"); idx >= 0 {
		headers, body := message[:idx], message[idx+2:]
		message = body
		for _, header := range strings.Split(headers, "\n") {
			rest, ok := strings.CutPrefix(header, "tagger ")
			if !ok {
				continue
			}
			// tagger NAME <EMAIL> UNIXTIME TIMEZONE
			start := strings.Index(rest, "<")
			end := strings.Index(rest, ">")
			if start < 0 || end < 0 || end < start {
				break
			}
			tagger = strings.TrimSpace(rest[:start])
			email = rest[start+1 : end]
			parts := strings.Fields(strings.TrimSpace(rest[end+1:]))
			if len(parts) > 0 {
				if unix, err := strconv.ParseInt(parts[0], 10, 64); err == nil {
					when = time.Unix(unix, 0).UTC().Format("2006-01-02 15:04:05 -0700")
				}
			}
		}
	}

	if targetCommit == "" {
		targetCommit = objectName
	}
	metadata := s.sourceMetadataFunc(SourceMetadataInfo{
		Email:               email,
		Commit:              targetCommit,
		Timestamp:           when,
		Repository:          remoteURL,
		RepositoryLocalPath: path,
	})
	var sb strings.Builder
	sb.WriteString("tag: ")
	sb.WriteString(tagName)
	sb.WriteString("\n")
	sb.WriteString(email)
	sb.WriteString("\n")
	sb.WriteString(tagger)
	sb.WriteString("\n")
	sb.WriteString(message)
	chunk := sources.Chunk{
		SourceName:     s.sourceName,
		SourceID:       s.sourceID,
		JobID:          s.jobID,
		SourceType:     s.sourceType,
		SourceMetadata: metadata,
		Data:           []byte(sb.String()),
		SourceVerify:   s.verify,
	}
	return reporter.ChunkOk(ctx, chunk)
}

func (s *Git) ScanCommits(ctx context.Context, repo *git.Repository, path string, scanOptions *ScanOptions, reporter sources.ChunkReporter) error {
	// Get the remote URL for reporting (may be empty)
	remoteURL := GetSafeRemoteURL(repo, "origin")
	var repoCtx context.Context

	if ctx.Value("repo") == nil {
		if remoteURL != "" {
			repoCtx = context.WithValue(ctx, "repo", remoteURL)
		} else {
			repoCtx = context.WithValue(ctx, "repo", path)
		}
	} else {
		repoCtx = ctx
	}

	// The scan can stop before the diff channel is drained, on max depth or on
	// reaching the base commit. Nothing else tells the parser that, so cancelling on
	// the way out is what shuts down the git processes still producing diffs. Without
	// it they sit blocked on a channel nobody is reading until the whole scan ends.
	repoCtx, cancel := context.WithCancel(repoCtx)
	defer cancel()

	logger := repoCtx.Logger()
	var logValues []any
	if scanOptions.BaseHash != "" {
		logValues = append(logValues, "base", scanOptions.BaseHash)
	}
	if scanOptions.HeadHash != "" {
		logValues = append(logValues, "head", scanOptions.HeadHash)
	}
	if scanOptions.MaxDepth > 0 {
		logValues = append(logValues, "max_depth", scanOptions.MaxDepth)
	}

	// git computes the base..head range, so every commit on diffChan is in scope.
	diffChan, err := s.parser.RepoPath(repoCtx, path, scanOptions.HeadHash, scanOptions.BaseHash, scanOptions.ExcludeGlobs, isRepoBare(path))
	if err != nil {
		return err
	}
	if diffChan == nil {
		return nil
	}

	logger.V(2).Info("scanning repo", logValues...)

	var (
		gitDir         = getGitDir(path)
		depth          int64
		lastCommitHash string
		blobs          = newBlobReader(repoCtx, gitDir)
	)
	defer func() {
		if err := blobs.close(); err != nil {
			logger.V(2).Info("git cat-file --batch exited with error", "error", err)
		}
	}()

	for diff := range diffChan {
		if scanOptions.MaxDepth > 0 && depth >= scanOptions.MaxDepth {
			logger.V(4).Info("reached max depth, stopping scan", "depth", depth)
			break
		}

		commit := diff.Commit
		fullHash := commit.Hash

		email := commit.Author
		when := commit.Date.UTC().Format("2006-01-02 15:04:05 -0700")
		if fullHash != lastCommitHash {
			depth++
			lastCommitHash = fullHash
			s.metrics.RecordCommitScanned()
			// Increment repo-specific commit counter
			atomic.AddUint64(&s.repoCommitsScanned, 1)
			logger.V(3).Info("scanning commit", "commit", fullHash)

			// Scan the commit metadata.
			// See https://github.com/trufflesecurity/trufflehog/issues/2683
			var (
				metadata = s.sourceMetadataFunc(SourceMetadataInfo{
					Email:               email,
					Commit:              fullHash,
					Timestamp:           when,
					Repository:          remoteURL,
					RepositoryLocalPath: path,
				})
				sb strings.Builder
			)
			sb.WriteString(email)
			sb.WriteString("\n")
			sb.WriteString(commit.Committer)
			sb.WriteString("\n")
			sb.WriteString(commit.Message.String())
			chunk := sources.Chunk{
				SourceName:     s.sourceName,
				SourceID:       s.sourceID,
				JobID:          s.jobID,
				SourceType:     s.sourceType,
				SourceMetadata: metadata,
				Data:           []byte(sb.String()),
				SourceVerify:   s.verify,
			}
			if err := reporter.ChunkOk(ctx, chunk); err != nil {
				return err
			}
		}

		fileName := diff.PathB
		if fileName == "" {
			continue
		}

		if !scanOptions.Filter.Pass(fileName) {
			logger.V(4).Info("skipping file", "commit", fullHash, "path", fileName, "reason", "excluded by path filter")
			continue
		}

		// Handle binary files by reading the entire file rather than using the diff.
		if diff.IsBinary {
			commitHash := plumbing.NewHash(fullHash)

			if s.skipBinaries || feature.ForceSkipBinaries.Load() {
				logger.V(4).Info("skipping file",
					"commit", commitHash.String()[:7],
					"path", fileName,
					"reason", "binary files are skipped")
				continue
			}

			metadata := s.sourceMetadataFunc(SourceMetadataInfo{
				File:                fileName,
				Email:               email,
				Commit:              fullHash,
				Timestamp:           when,
				Repository:          remoteURL,
				RepositoryLocalPath: path,
			})
			chunkSkel := &sources.Chunk{
				SourceName:     s.sourceName,
				SourceID:       s.sourceID,
				JobID:          s.jobID,
				SourceType:     s.sourceType,
				SourceMetadata: metadata,
				SourceVerify:   s.verify,
			}

			err := errBlobUnavailable
			if diff.BlobHash != "" {
				err = handleBinaryBlob(repoCtx, blobs, reporter, chunkSkel, commitHash, diff.BlobHash, fileName, s.skipArchives)
				if errors.Is(err, errBlobUnavailable) {
					logger.V(3).Info("reading binary file with its own git cat-file", "commit", commitHash, "path", fileName, "reason", err)
				}
			}
			if errors.Is(err, errBlobUnavailable) {
				err = HandleBinary(repoCtx, gitDir, reporter, chunkSkel, commitHash, fileName, s.skipArchives)
			}
			if err != nil {
				logger.Error(
					err,
					"error handling binary file",
					"commit", commitHash,
					"path", fileName,
				)
			}
			continue
		}

		if diff.Len() > sources.DefaultChunkSize+sources.DefaultPeekSize {
			s.gitChunk(repoCtx, diff, fileName, email, fullHash, when, remoteURL, reporter)
			continue
		}

		chunkData := func(d *gitparse.Diff) error {
			metadata := s.sourceMetadataFunc(SourceMetadataInfo{
				File:                fileName,
				Email:               email,
				Commit:              fullHash,
				Timestamp:           when,
				Repository:          remoteURL,
				RepositoryLocalPath: path,
				Line:                int64(diff.LineStart),
			})

			reader, err := d.ReadCloser()
			if err != nil {
				logger.Error(
					err, "error creating reader for commits",
					"commit", fullHash,
					"path", fileName,
				)
				return nil
			}
			defer func() { _ = reader.Close() }()

			data := make([]byte, d.Len())
			if _, err := io.ReadFull(reader, data); err != nil {
				logger.Error(
					err, "error reading diff content for commit",
					"commit", fullHash,
					"path", fileName,
				)
				return nil
			}
			chunk := sources.Chunk{
				SourceName:     s.sourceName,
				SourceID:       s.sourceID,
				JobID:          s.jobID,
				SourceType:     s.sourceType,
				SourceMetadata: metadata,
				Data:           data,
				SourceVerify:   s.verify,
			}
			return reporter.ChunkOk(ctx, chunk)
		}
		if err := chunkData(diff); err != nil {
			return err
		}
	}

	// empty base..head range exits successfully
	if scanOptions.BaseHash != "" && depth == 0 {
		logger.Info("no commits in range", logValues...)
	}
	return nil
}

func (s *Git) gitChunk(ctx context.Context, diff *gitparse.Diff, fileName, email, hash, when, urlMetadata string, reporter sources.ChunkReporter) {
	reader, err := diff.ReadCloser()
	if err != nil {
		ctx.Logger().Error(err, "error creating reader for chunk", "filename", fileName, "commit", hash, "file", diff.PathB)
		return
	}
	defer func() { _ = reader.Close() }()

	originalChunk := bufio.NewScanner(reader)
	// Default bufio max token size (64 KB) is too small for files with long lines
	// (e.g. minified JS, base64 blobs). Raise the cap to 10 MB so those lines
	// are still scanned; the oversize-line path below will chunk them correctly.
	// The initial buffer starts at 4 KB (same as bufio's default) and grows only
	// when a line actually exceeds the current size, keeping allocations cheap for
	// the common case of small diffs.
	const maxScanTokenSize = 10 * 1024 * 1024
	originalChunk.Buffer(make([]byte, 4096), maxScanTokenSize)
	newChunkBuffer := bytes.Buffer{}
	lastOffset := 0
	for offset := 0; originalChunk.Scan(); offset++ {
		line := make([]byte, len(originalChunk.Bytes())+1)
		copy(line, originalChunk.Bytes())
		line[len(line)-1] = byte('\n')
		if len(line) > sources.DefaultChunkSize || len(line)+newChunkBuffer.Len() > sources.DefaultChunkSize {
			// Add oversize chunk info
			if newChunkBuffer.Len() > 0 {
				// Send the existing fragment.
				metadata := s.sourceMetadataFunc(SourceMetadataInfo{
					File:       fileName,
					Email:      email,
					Commit:     hash,
					Timestamp:  when,
					Repository: urlMetadata,
					Line:       int64(diff.LineStart + lastOffset),
				})
				chunk := sources.Chunk{
					SourceName:     s.sourceName,
					SourceID:       s.sourceID,
					JobID:          s.jobID,
					SourceType:     s.sourceType,
					SourceMetadata: metadata,
					Data:           append([]byte{}, newChunkBuffer.Bytes()...),
					SourceVerify:   s.verify,
				}
				if err := reporter.ChunkOk(ctx, chunk); err != nil {
					// TODO: Return error.
					return
				}

				newChunkBuffer.Reset()
				lastOffset = offset
			}
			if len(line) > sources.DefaultChunkSize {
				// Send the oversize line.
				metadata := s.sourceMetadataFunc(SourceMetadataInfo{
					File:       fileName,
					Email:      email,
					Commit:     hash,
					Timestamp:  when,
					Repository: urlMetadata,
					Line:       int64(diff.LineStart + offset),
				})
				chunk := sources.Chunk{
					SourceName:     s.sourceName,
					SourceID:       s.sourceID,
					JobID:          s.jobID,
					SourceType:     s.sourceType,
					SourceMetadata: metadata,
					Data:           line,
					SourceVerify:   s.verify,
				}
				if err := reporter.ChunkOk(ctx, chunk); err != nil {
					// TODO: Return error.
					return
				}
				continue
			}
		}

		if _, err := newChunkBuffer.Write(line); err != nil {
			ctx.Logger().Error(err, "error writing to chunk buffer", "filename", fileName, "commit", hash, "file", diff.PathB)
		}
	}
	if err := originalChunk.Err(); err != nil {
		// A single diff line exceeding maxScanTokenSize (e.g. minified JS or a
		// base64 blob) is an expected condition for pathological files, not a
		// failure. bufio.Scanner stops after this line, so the remainder of the
		// diff is not scanned; log at a lower level to keep it out of the error
		// stream while still recording that content was truncated. Genuine reader
		// errors are still surfaced at ERROR.
		if errors.Is(err, bufio.ErrTooLong) {
			ctx.Logger().V(4).Info("skipping oversize diff line; remainder of file not scanned",
				"filename", fileName, "commit", hash, "file", diff.PathB, "max_line_bytes", maxScanTokenSize)
		} else {
			ctx.Logger().Error(err, "error scanning chunk", "filename", fileName, "commit", hash, "file", diff.PathB)
		}
	}
	// Send anything still in the new chunk buffer
	if newChunkBuffer.Len() > 0 {
		metadata := s.sourceMetadataFunc(SourceMetadataInfo{
			File:       fileName,
			Email:      email,
			Commit:     hash,
			Timestamp:  when,
			Repository: urlMetadata,
			Line:       int64(diff.LineStart + lastOffset),
		})
		chunk := sources.Chunk{
			SourceName:     s.sourceName,
			SourceID:       s.sourceID,
			JobID:          s.jobID,
			SourceType:     s.sourceType,
			SourceMetadata: metadata,
			Data:           append([]byte{}, newChunkBuffer.Bytes()...),
			SourceVerify:   s.verify,
		}
		if err := reporter.ChunkOk(ctx, chunk); err != nil {
			// TODO: Return error.
			return
		}
	}
}

// ScanStaged chunks staged changes.
func (s *Git) ScanStaged(ctx context.Context, repo *git.Repository, path string, scanOptions *ScanOptions, reporter sources.ChunkReporter) error {
	// Get the URL metadata for reporting (may be empty).
	urlMetadata := GetSafeRemoteURL(repo, "origin")

	diffChan, err := s.parser.Staged(ctx, path)
	if err != nil {
		return err
	}
	if diffChan == nil {
		return nil
	}

	logger := ctx.Logger()
	var logValues []any
	logValues = append(logValues, "path", path)
	if scanOptions.BaseHash != "" {
		logValues = append(logValues, "base", scanOptions.BaseHash)
	}
	if scanOptions.HeadHash != "" {
		logValues = append(logValues, "head", scanOptions.HeadHash)
	}
	if scanOptions.MaxDepth > 0 {
		logValues = append(logValues, "max_depth", scanOptions.MaxDepth)
	}

	logger.V(2).Info("scanning staged changes", logValues...)

	var (
		reachedBase    = false
		gitDir         = getGitDir(path)
		depth          int64
		lastCommitHash string
	)
	for diff := range diffChan {
		fullHash := diff.Commit.Hash
		logger := context.WithValues(ctx, "commit", fullHash, "path", diff.PathB).Logger()
		logger.V(3).Info("scanning staged changes from git")

		if scanOptions.MaxDepth > 0 && depth >= scanOptions.MaxDepth {
			logger.V(4).Info("reached max depth, stopping scan", "depth", depth)
			break
		}

		if fullHash != lastCommitHash {
			depth++
			lastCommitHash = fullHash
			s.metrics.RecordCommitScanned()
			// Increment repo-specific commit counter
			atomic.AddUint64(&s.repoCommitsScanned, 1)
		}

		if reachedBase && fullHash != scanOptions.BaseHash {
			break
		}

		if scanOptions.BaseHash != "" && fullHash == scanOptions.BaseHash {
			logger.V(4).Info("reached base hash, finishing scanning files")
			reachedBase = true
		}

		if !scanOptions.Filter.Pass(diff.PathB) {
			logger.V(4).Info("skipping file", "reason", "excluded by path filter")
			continue
		}

		fileName := diff.PathB
		if fileName == "" {
			continue
		}

		email := diff.Commit.Author
		when := diff.Commit.Date.UTC().Format("2006-01-02 15:04:05 -0700")

		// Handle binary files by reading the entire file rather than using the diff.
		if diff.IsBinary {
			commitHash := plumbing.NewHash(fullHash)

			if s.skipBinaries || feature.ForceSkipBinaries.Load() {
				logger.V(4).Info("skipping file", "reason", "binary files are skipped")
				continue
			}

			metadata := s.sourceMetadataFunc(SourceMetadataInfo{
				File:                fileName,
				Email:               email,
				Commit:              "Staged",
				Timestamp:           when,
				Repository:          urlMetadata,
				RepositoryLocalPath: path,
			})
			chunkSkel := &sources.Chunk{
				SourceName:     s.sourceName,
				SourceID:       s.sourceID,
				JobID:          s.jobID,
				SourceType:     s.sourceType,
				SourceMetadata: metadata,
				SourceVerify:   s.verify,
			}
			if err := HandleBinary(ctx, gitDir, reporter, chunkSkel, commitHash, fileName, s.skipArchives); err != nil {
				logger.Error(err, "error handling binary file")
			}
			continue
		}

		chunkData := func(d *gitparse.Diff) error {
			metadata := s.sourceMetadataFunc(SourceMetadataInfo{
				File:                fileName,
				Email:               email,
				Commit:              "Staged",
				Timestamp:           when,
				Repository:          urlMetadata,
				RepositoryLocalPath: path,
				Line:                int64(diff.LineStart),
			})

			reader, err := d.ReadCloser()
			if err != nil {
				logger.Error(err, "error creating reader for staged")
				return nil
			}
			defer func() { _ = reader.Close() }()

			data := make([]byte, d.Len())
			if _, err := reader.Read(data); err != nil {
				logger.Error(err, "error reading diff content for staged")
				return nil
			}
			chunk := sources.Chunk{
				SourceName:     s.sourceName,
				SourceID:       s.sourceID,
				JobID:          s.jobID,
				SourceType:     s.sourceType,
				SourceMetadata: metadata,
				Data:           data,
				SourceVerify:   s.verify,
			}
			return reporter.ChunkOk(ctx, chunk)
		}
		if err := chunkData(diff); err != nil {
			return err
		}
	}
	return nil
}

func (s *Git) ScanRepo(ctx context.Context, repo *git.Repository, repoPath string, scanOptions *ScanOptions, reporter sources.ChunkReporter) error {
	if scanOptions == nil {
		scanOptions = NewScanOptions()
	}
	if err := normalizeConfig(ctx, scanOptions, repo, repoPath); err != nil {
		return err
	}
	start := time.Now().Unix()

	// The repoPath is usually a temp folder, so add the remote to the log fields once here
	// and every line below (commits, staged changes, the summary) says which repo it is about.
	// Other sources may have added it already, in which case we don't add it again.
	if ctx.Value("repo") == nil {
		repoName := GetSafeRemoteURL(repo, "origin")
		if repoName == "" {
			repoName = repoPath
		}
		ctx = context.WithValue(ctx, "repo", repoName)
	}

	// Reset the repo-specific commit counter
	atomic.StoreUint64(&s.repoCommitsScanned, 0)

	if err := s.ScanCommits(ctx, repo, repoPath, scanOptions, reporter); err != nil {
		// Record that we've failed to scan this repo
		s.metrics.RecordRepoScanned(statusFailure)
		return err
	}
	// Annotated tag messages never show up in the git log output, so scan them
	// separately; a failure here should not lose the commit findings. Tags are
	// not part of any commit range, so only scan them on full-history scans:
	// with a base/head range (--since-commit, --branch, pre-commit) or a max
	// depth, scanning tags would report every tag in history, including tags
	// unrelated to the scanned commits.
	if scanOptions.BaseHash == "" && scanOptions.HeadHash == "" && scanOptions.MaxDepth <= 0 {
		if err := s.ScanTags(ctx, repo, repoPath, reporter); err != nil {
			ctx.Logger().Error(err, "error scanning annotated tag messages")
		}
	}
	// Skip staged scanning for mirror/bare clones
	if !isRepoBare(repoPath) {
		if err := s.ScanStaged(ctx, repo, repoPath, scanOptions, reporter); err != nil {
			ctx.Logger().Error(err, "error scanning staged changes")
		}
	}

	// Get the number of commits scanned in this repo
	commitsScannedInRepo := atomic.LoadUint64(&s.repoCommitsScanned)

	scanTime := time.Now().Unix() - start
	ctx.Logger().V(2).Info(
		"scanning git repo complete",
		"path", repoPath,
		"time_seconds", scanTime,
		"commits_scanned", commitsScannedInRepo,
	)

	// Record that we've scanned a repo successfully
	s.metrics.RecordRepoScanned(statusSuccess)
	return nil
}

// normalizeConfig updates scanOptions with the resolved base and head commit hashes.
// It's designed to handle scenarios where BaseHash and HeadHash in scanOptions might be branch names or
// other non-hash references. This ensures that both the base and head commits are resolved to actual commit hashes.
// If either commit cannot be resolved, it returns early.
// If both are resolved, it finds and sets the merge base in scanOptions.
func normalizeConfig(ctx context.Context, scanOptions *ScanOptions, repo *git.Repository, repoPath string) error {
	baseCommit, err := resolveAndSetCommit(repo, &scanOptions.BaseHash)
	if err != nil {
		return err
	}

	headCommit, err := resolveAndSetCommit(repo, &scanOptions.HeadHash)
	if err != nil {
		return err
	}

	if baseCommit == nil || headCommit == nil {
		return nil
	}

	base, err := mergeBase(ctx, repoPath, headCommit.Hash.String(), baseCommit.Hash.String())
	if err != nil {
		return err
	}
	scanOptions.BaseHash = base

	return nil
}

// mergeBase returns the best common ancestor of head and base. It uses the git
// CLI with the parser's environment so it sees the same history as the scan,
// including shallow grafts, which go-git's MergeBase does not respect.
func mergeBase(ctx context.Context, repoPath, head, base string) (string, error) {
	env, err := gitparse.CommandEnv(repoPath, isRepoBare(repoPath))
	if err != nil {
		return "", err
	}
	cmd := exec.CommandContext(ctx, "git", "-C", repoPath, "merge-base", head, base)
	cmd.Env = env
	out, err := cmd.Output()

	var exitErr *exec.ExitError
	switch {
	case errors.As(err, &exitErr) && exitErr.ExitCode() == 1 && len(exitErr.Stderr) == 0:
		// git merge-base exits 1 with no output when the commits share no ancestor.
		out = nil
	case errors.As(err, &exitErr):
		return "", fmt.Errorf("unable to resolve merge base: %w: %s", err, strings.TrimSpace(string(exitErr.Stderr)))
	case err != nil:
		return "", fmt.Errorf("unable to resolve merge base: %w", err)
	}

	result := strings.TrimSpace(string(out))
	if result != "" {
		return result, nil
	}
	message := "unable to resolve merge base: no merge base found"
	if isShallowRepo(ctx, repoPath, env) {
		// In a shallow clone the fork point may simply be below the boundary,
		// which otherwise reads like the histories are unrelated.
		message += " (repository is shallow; fetch more history)"
	}
	return "", errors.New(message)
}

// isShallowRepo reports whether repoPath is a shallow clone. Any error counts as not shallow.
func isShallowRepo(ctx context.Context, repoPath string, env []string) bool {
	cmd := exec.CommandContext(ctx, "git", "-C", repoPath, "rev-parse", "--is-shallow-repository")
	cmd.Env = env
	out, err := cmd.Output()
	return err == nil && strings.TrimSpace(string(out)) == "true"
}

// resolveAndSetCommit resolves a Git reference to a commit object and updates the reference if it was not a direct hash.
// Returns the commit object and any error encountered.
func resolveAndSetCommit(repo *git.Repository, ref *string) (*object.Commit, error) {
	if repo == nil || ref == nil {
		return nil, fmt.Errorf("repo and ref must be non-nil")
	}
	if len(*ref) == 0 {
		return nil, nil
	}

	originalRef := *ref
	resolvedRef, err := resolveHash(repo, originalRef)
	if err != nil {
		return nil, fmt.Errorf("unable to resolve ref: %w", err)
	}

	commit, err := repo.CommitObject(plumbing.NewHash(resolvedRef))
	if err != nil {
		return nil, fmt.Errorf("unable to resolve commit: %w", err)
	}

	if originalRef != resolvedRef {
		*ref = resolvedRef
	}

	return commit, nil
}

func resolveHash(repo *git.Repository, ref string) (string, error) {
	if plumbing.IsHash(ref) {
		return ref, nil
	}

	resolved, err := TryAdditionalBaseRefs(repo, ref)
	if err != nil {
		return "", err
	}
	return resolved.String(), nil
}

// stripPassword removes username:password contents from URLs. The first return value is the cleaned URL and the second
// is the password that was returned, if any. Callers can therefore use this function to identify secret material to
// redact elsewhere. If the argument begins with git@, it is returned unchanged, and the returned password is the empty
// string. If the argument is otherwise not parseable by url.Parse, an error is returned.
func stripPassword(u string) (string, string, error) {
	if strings.HasPrefix(u, "git@") {
		return u, "", nil
	}

	repoURL, err := url.Parse(u)
	if err != nil {
		return "", "", fmt.Errorf("repo remote is not a URI: %w", err)
	}

	password, _ := repoURL.User.Password()
	repoURL.User = nil

	return repoURL.String(), password, nil
}

// TryAdditionalBaseRefs looks for additional possible base refs for a repo and returns a hash if found.
func TryAdditionalBaseRefs(repo *git.Repository, base string) (*plumbing.Hash, error) {
	revisionPrefixes := []string{
		"",
		"refs/heads/",
		"refs/remotes/origin/",
	}
	for _, prefix := range revisionPrefixes {
		outHash, err := repo.ResolveRevision(plumbing.Revision(prefix + base))
		if errors.Is(err, plumbing.ErrReferenceNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		return outHash, nil
	}

	return nil, fmt.Errorf("no base refs succeeded for base: %q", base)
}

// prepareRepoSinceCommit clones a repo starting at the given commitHash and returns the cloned repo path.
func prepareRepoSinceCommit(ctx context.Context, uriString, clonePath, commitHash string, trustLocalGitConfig bool, isBare bool) (string, bool, error) {
	if commitHash == "" {
		return PrepareRepo(ctx, uriString, clonePath, trustLocalGitConfig, isBare)
	}
	// TODO: refactor with PrepareRepo to remove duplicated logic

	// The git CLI doesn't have an option to shallow clone starting at a commit
	// hash, but it does have an option to shallow clone since a timestamp. If
	// the uriString is github.com, then we query the API for the timestamp of the
	// hash and use that to clone.

	uri, err := GitURLParse(uriString)
	if err != nil {
		return "", false, fmt.Errorf("unable to parse Git URI: %s", err)
	}

	if uri.Scheme == "file" || uri.Host != "github.com" {
		return PrepareRepo(ctx, uriString, "", trustLocalGitConfig, isBare)
	}

	uriPath := strings.TrimPrefix(uri.Path, "/")
	owner, repoName, found := strings.Cut(uriPath, "/")
	if !found {
		return PrepareRepo(ctx, uriString, clonePath, trustLocalGitConfig, isBare)
	}

	client := github.NewClient(nil)
	if token := os.Getenv("GITHUB_TOKEN"); token != "" {
		ts := oauth2.StaticTokenSource(
			&oauth2.Token{AccessToken: token},
		)
		tc := oauth2.NewClient(ctx, ts)
		client = github.NewClient(tc)
	}

	commit, _, err := client.Git.GetCommit(ctx, owner, repoName, commitHash)
	if err != nil {
		// the GitHub error can say why: not found, no access, or rate limited
		ctx.Logger().V(4).Info("could not look up base commit on GitHub; cloning full history",
			"commit", commitHash, "reason", err.Error())
		return PrepareRepo(ctx, uriString, clonePath, trustLocalGitConfig, isBare)
	}
	var timestamp string
	{
		author := commit.GetAuthor()
		if author == nil {
			ctx.Logger().V(4).Info("base commit has no author date; cloning full history", "commit", commitHash)
			return PrepareRepo(ctx, uriString, clonePath, trustLocalGitConfig, isBare)
		}
		timestamp = author.GetDate().Format(time.RFC3339)
	}

	remotePath := uri.String()
	var path string
	switch {
	case uri.User != nil:
		ctx.Logger().V(1).Info("cloning repo with authentication", "uri", uri.Redacted())
		password, ok := uri.User.Password()
		if !ok {
			return "", true, fmt.Errorf("password must be included in Git repo URL when username is provided")
		}

		path, _, err = CloneRepoUsingToken(ctx, password, remotePath, clonePath, uri.User.Username(), true, "--shallow-since", timestamp)
		if err != nil {
			return path, true, fmt.Errorf("failed to clone authenticated Git repo (%s): %w", uri.Redacted(), err)
		}
	default:
		ctx.Logger().V(1).Info("cloning repo without authentication", "uri", uri)
		path, _, err = CloneRepoUsingUnauthenticated(ctx, remotePath, clonePath, "--shallow-since", timestamp)
		if err != nil {
			return path, true, fmt.Errorf("failed to clone unauthenticated Git repo (%s): %w", remotePath, err)
		}
	}

	ctx.Logger().V(1).Info("cloned repo", "path", path)
	return path, true, nil
}

// PrepareRepo clones a repo if possible and returns the cloned repo path.
// isBare and trustLocalGitConfig are only used for file:// URIs.
func PrepareRepo(ctx context.Context, uriString, clonePath string, trustLocalGitConfig bool, isBare bool) (string, bool, error) {
	var path string
	uri, err := GitURLParse(uriString)
	if err != nil {
		return "", false, fmt.Errorf("unable to parse Git URI: %s", err)
	}

	remote := false
	switch uri.Scheme {
	case "file":
		switch {
		case trustLocalGitConfig:
			path = fmt.Sprintf("%s%s", uri.Host, uri.Path)
		default:
			normalizedURI, err := normalizeFileURI(uri)
			if err != nil {
				return "", remote, fmt.Errorf("failed to normalize file URI (%s): %w", uriString, err)
			}

			args := []string{}
			if isBare {
				args = append(args, "--bare")
			}
			path, _, err = CloneRepo(ctx, uri.User, normalizedURI.String(), clonePath, false, args...)
			if err != nil {
				return path, remote, fmt.Errorf("failed to clone file Git repo (%s): %w", normalizedURI.String(), err)
			}

			if !isRepoBare(path) {
				// Only copy index file for non-bare clones from working directory repos. This is used to see staged changes.
				// Note: To scan **un**staged changes in the future, we'd need to set core.worktree to the original path.
				uriPath := normalizedURI.Path

				// Resolve the actual git directory (handles both regular repos and worktrees)
				originalGitDir, err := resolveGitDir(uriPath)
				if err != nil {
					return path, remote, fmt.Errorf("failed to resolve git directory: %w", err)
				}

				originalIndexPath := filepath.Join(originalGitDir, "index")
				clonedIndexPath := filepath.Join(path, gitDirName, "index")

				indexData, err := os.ReadFile(originalIndexPath)
				if err != nil {
					return path, remote, fmt.Errorf("failed to read index file: %w", err)
				}
				if err := os.WriteFile(clonedIndexPath, indexData, 0o644); err != nil {
					return path, remote, fmt.Errorf("failed to write index file: %w", err)
				}

				// Add the source object store as an alternate so staged blobs are accessible.
				// git clone with file:// only transfers reachable objects; staged blobs must
				// be reached via the original object store.
				// For worktrees, the commondir file points to the main repo's git dir
				// which holds the actual shared object store.
				sourceObjectsPath := filepath.Join(originalGitDir, "objects")
				if commondirData, err := os.ReadFile(filepath.Join(originalGitDir, "commondir")); err == nil {
					commondir := strings.TrimSpace(string(commondirData))
					if !filepath.IsAbs(commondir) {
						commondir = filepath.Join(originalGitDir, commondir)
					}
					sourceObjectsPath = filepath.Join(filepath.Clean(commondir), "objects")
				}
				alternatesPath := filepath.Join(path, gitDirName, "objects", "info", "alternates")
				if err := os.MkdirAll(filepath.Dir(alternatesPath), 0o755); err == nil {
					_ = os.WriteFile(alternatesPath, []byte(sourceObjectsPath+"\n"), 0o644)
				}
			}
		}
	case "http", "https":
		remotePath := uri.String()
		remote = true
		switch {
		case uri.User != nil:
			ctx.Logger().V(1).Info("cloning repo with authentication", "uri", uri.Redacted())
			password, ok := uri.User.Password()
			if !ok {
				return "", remote, fmt.Errorf("password must be included in Git repo URL when username is provided")
			}

			path, _, err = CloneRepoUsingToken(ctx, password, remotePath, clonePath, uri.User.Username(), true)
			if err != nil {
				return path, remote, fmt.Errorf("failed to clone authenticated Git repo (%s): %w", uri.Redacted(), err)
			}
		default:
			ctx.Logger().V(1).Info("cloning repo without authentication", "uri", uri)
			path, _, err = CloneRepoUsingUnauthenticated(ctx, remotePath, clonePath)
			if err != nil {
				return path, remote, fmt.Errorf("failed to clone unauthenticated Git repo (%s): %w", remotePath, err)
			}
		}
	case "ssh":
		remotePath := uri.String()
		remote = true
		path, _, err = CloneRepoUsingSSH(ctx, remotePath)
		if err != nil {
			return path, remote, fmt.Errorf("failed to clone unauthenticated Git repo (%s): %w", remotePath, err)
		}
	default:
		return "", remote, fmt.Errorf("unsupported Git URI: %s", uriString)
	}

	ctx.Logger().V(1).Info("cloned repo", "path", path)
	return path, remote, nil
}

// GetSafeRemoteURL is a helper function that will attempt to get a safe URL first
// from the preferred remote name, falling back to the first remote name
// available, or an empty string if there are no remotes.
func GetSafeRemoteURL(repo *git.Repository, preferred string) string {
	remote, err := repo.Remote(preferred)
	if err != nil {
		var remotes []*git.Remote
		if remotes, err = repo.Remotes(); err != nil {
			return ""
		}
		if len(remotes) == 0 {
			return ""
		}
		remote = remotes[0]
	}
	// URLs is guaranteed to be non-empty
	safeURL, _, err := stripPassword(remote.Config().URLs[0])
	if err != nil {
		return ""
	}
	return safeURL
}

func HandleBinary(
	ctx context.Context,
	gitDir string,
	reporter sources.ChunkReporter,
	chunkSkel *sources.Chunk,
	commitHash plumbing.Hash,
	path string,
	skipArchives bool,
) (err error) {
	fileCtx := context.WithValues(ctx, "commit", commitHash.String()[:7], "path", path)
	fileCtx.Logger().V(3).Info("handling binary file")

	if common.SkipFile(path) {
		fileCtx.Logger().V(4).Info("skipping file", "reason", "ignored file extension")
		return nil
	}

	const cmdTimeout = 60 * time.Second
	// NOTE: This kludge ensures the context timeout for the 'git cat-file' command
	// matches the timeout for the HandleFile operation.
	// By setting both timeouts to the same value, we can be more confident
	// that both operations will run for the same duration.
	// The command execution includes a small Wait delay before terminating the process,
	// giving HandleFile time to respect the context
	// and return before the process is forcibly killed.
	// This approach helps prevent premature termination and allows for more complete processing.

	// TODO: Develop a more robust mechanism to ensure consistent timeout behavior between the command execution
	// and the HandleFile operation. This should prevent premature termination and allow for complete processing.
	handlers.SetArchiveMaxTimeout(cmdTimeout)

	// Create a timeout context for the 'git cat-file' command to ensure it does not run indefinitely.
	// This prevents potential resource exhaustion by terminating the command if it exceeds the specified duration.
	catFileCtx, cancel := context.WithTimeoutCause(fileCtx, cmdTimeout, errors.New("git cat-file timeout"))
	defer cancel()

	cmd := exec.CommandContext(catFileCtx, "git", "-C", gitDir, "cat-file", "blob", commitHash.String()+":"+path)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	cmd.WaitDelay = cmdWaitDelay // give the command a chance to finish before the timeout :)

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("error running git cat-file: %w\n%s", err, stderr.Bytes())
	}

	if err := cmd.Start(); err != nil {
		return fmt.Errorf("error starting git cat-file: %w\n%s", err, stderr.Bytes())
	}

	// Ensure all data from the reader (stdout) is consumed to prevent broken pipe errors.
	// This operation discards any remaining data after HandleFile completion.
	// If the reader is fully consumed, the copy is essentially a no-op.
	// If an error occurs while discarding, it will be logged and combined with any existing error.
	// The command's completion is then awaited and any execution errors are handled.
	defer func() {
		n, copyErr := io.Copy(io.Discard, stdout)
		if copyErr != nil {
			fileCtx.Logger().Error(
				copyErr,
				"Failed to discard remaining stdout data after HandleFile completion",
			)
		}

		if n > 0 {
			fileCtx.Logger().V(5).Info(
				"HandleFile did not consume all stdout data; excess discarded",
				"bytes_discarded", n)
		}

		// Wait for the command to finish and handle any errors.
		waitErr := cmd.Wait()
		err = errors.Join(err, copyErr, waitErr)
	}()

	return handlers.HandleFile(catFileCtx, stdout, chunkSkel, reporter, handlers.WithSkipArchives(skipArchives))
}

func (s *Source) Enumerate(ctx context.Context, reporter sources.UnitReporter) error {
	for _, repo := range s.conn.GetDirectories() {
		if repo == "" {
			continue
		}
		unit := SourceUnit{ID: repo, Kind: UnitDir}
		if err := reporter.UnitOk(ctx, unit); err != nil {
			return err
		}
	}
	for _, repo := range s.conn.GetRepositories() {
		if repo == "" {
			continue
		}
		unit := SourceUnit{ID: repo, Kind: UnitRepo}
		if err := reporter.UnitOk(ctx, unit); err != nil {
			return err
		}
	}
	return nil
}

func (s *Source) ChunkUnit(ctx context.Context, unit sources.SourceUnit, reporter sources.ChunkReporter) error {
	unitID, kind := unit.SourceUnitID()

	switch kind {
	case UnitRepo:
		return s.scanRepo(ctx, unitID, reporter)
	case UnitDir:
		return s.scanDir(ctx, unitID, reporter)
	default:
		return fmt.Errorf("unexpected git unit kind: %q", kind)
	}
}

func (s *Source) UnmarshalSourceUnit(data []byte) (sources.SourceUnit, error) {
	return UnmarshalUnit(data)
}

// isRepoBare returns true if the repo path does NOT contain a .git directory.
// This is a helper function used outside of the source struct.
func isRepoBare(repoPath string) bool {
	_, err := os.Stat(filepath.Join(repoPath, gitDirName))
	return os.IsNotExist(err)
}
