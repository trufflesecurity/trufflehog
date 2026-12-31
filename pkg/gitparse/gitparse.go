package gitparse

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-logr/logr"

	"github.com/trufflesecurity/trufflehog/v3/pkg/common"
	"github.com/trufflesecurity/trufflehog/v3/pkg/context"
	"github.com/trufflesecurity/trufflehog/v3/pkg/feature"
	bufferwriter "github.com/trufflesecurity/trufflehog/v3/pkg/writers/buffer_writer"
	bufferedfilewriter "github.com/trufflesecurity/trufflehog/v3/pkg/writers/buffered_file_writer"
)

const (
	// defaultDateFormat is the standard date format for git.
	// Uses ISO 8601 format to avoid locale-dependent weekday/month names.
	defaultDateFormat = time.RFC3339

	// defaultMaxDiffSize is the maximum size for a diff. Larger diffs will be cut off.
	defaultMaxDiffSize int64 = 2 * 1024 * 1024 * 1024 // 2GB

	// defaultMaxCommitSize is the maximum size for a commit. Larger commits will be cut off.
	defaultMaxCommitSize int64 = 2 * 1024 * 1024 * 1024 // 2GB

	// defaultWaitDelay is the default time to wait after context cancellation before forcefully killing git processes.
	defaultWaitDelay = 5 * time.Second

	// logGroupSize is the number of commits per `git log` in the lower-memory scan mode.
	logGroupSize = 5000
)

// contentWriter defines a common interface for writing, reading, and managing diff content.
// It abstracts the underlying storage mechanism, allowing flexibility in how content is handled.
// This interface enables the use of different content storage strategies (e.g., in-memory buffer, file-based storage)
// based on performance needs or resource constraints, providing a unified way to interact with different content types.
type contentWriter interface { // Write appends data to the content storage.
	// Write appends data to the content storage.
	Write(data []byte) (int, error)
	// ReadCloser provides a reader for accessing stored content.
	ReadCloser() (io.ReadCloser, error)
	// CloseForWriting closes the content storage for writing.
	CloseForWriting() error
	// Len returns the current size of the content.
	Len() int
	// String returns the content as a string or an error if the content cannot be converted to a string.
	String() (string, error)
}

// Diff contains the information about a file diff in a commit.
// It abstracts the underlying content representation, allowing for flexible handling of diff content.
// The use of contentWriter enables the management of diff data either in memory or on disk,
// based on its size, optimizing resource usage and performance.
type Diff struct {
	PathB     string
	LineStart int
	IsBinary  bool
	// BlobHash is the full object name of the file after the change, taken from
	// the diff's index line. It is empty when git printed a short or all-zero one.
	BlobHash string
	// OldBlobHash is the same for the file before the change. It is empty for a
	// new file.
	OldBlobHash string

	Commit *Commit

	// Err is set when part of the history could not be walked. It comes on a last
	// Diff that holds nothing else, not even a Commit.
	Err error

	contentWriter contentWriter
	incomplete    bool
}

type diffOption func(*Diff)

// withPathB sets the PathB option.
func withPathB(pathB string) diffOption { return func(d *Diff) { d.PathB = pathB } }

// withCustomContentWriter sets the useCustomContentWriter option.
func withCustomContentWriter(cr contentWriter) diffOption {
	return func(d *Diff) { d.contentWriter = cr }
}

// newDiff creates a new Diff with a threshold and an associated commit.
// All Diffs must have an associated commit.
// The contentWriter is used to manage the diff's content, allowing for flexible handling of diff data.
// By default, a buffer is used as the contentWriter, but this can be overridden with a custom contentWriter.
func newDiff(commit *Commit, opts ...diffOption) *Diff {
	diff := &Diff{Commit: commit}
	for _, opt := range opts {
		opt(diff)
	}

	if diff.contentWriter == nil {
		diff.contentWriter = bufferwriter.New()
	}

	return diff
}

// Len returns the length of the storage.
func (d *Diff) Len() int { return d.contentWriter.Len() }

// ReadCloser returns a ReadCloser for the contentWriter.
func (d *Diff) ReadCloser() (io.ReadCloser, error) { return d.contentWriter.ReadCloser() }

// write delegates to the contentWriter.
func (d *Diff) write(p []byte) error {
	_, err := d.contentWriter.Write(p)
	if err != nil {
		d.incomplete = true
	}
	return err
}

// finalize ensures proper closure of resources associated with the Diff.
// handle the final flush in the finalize method, in case there's data remaining in the buffer.
// This method should be called to release resources, especially when writing to a file.
func (d *Diff) finalize() error {
	err := d.contentWriter.CloseForWriting()
	if err != nil {
		d.incomplete = true
	}
	return err
}

// Incomplete reports whether some of the content could not be stored, for
// example because the disk was full.
func (d *Diff) Incomplete() bool { return d.incomplete }

// Discard releases the content of a diff that nobody will read. A large diff can
// be in a temp file, which is only deleted once its reader is closed.
func (d *Diff) Discard() error {
	if d.contentWriter == nil || d.Len() == 0 {
		return nil
	}
	reader, err := d.ReadCloser()
	if err != nil || reader == nil {
		return err
	}
	return reader.Close()
}

// Commit contains commit header info and diffs.
type Commit struct {
	Hash      string
	Author    string
	Committer string
	Date      time.Time
	Message   strings.Builder
	Size      int // in bytes

	hasDiffs bool
}

// Parser sets values used in GitParse.
type Parser struct {
	maxDiffSize   int64
	maxCommitSize int64
	dateFormat    string
	waitDelay     time.Duration

	useCustomContentWriter bool

	// headFirst, lowMemoryScan and groupSize let tests change these mode without a global (feature flag)
	headFirst     bool
	lowMemoryScan bool
	groupSize     int
}

type ParseState int

const (
	Initial ParseState = iota
	CommitLine
	MergeLine
	AuthorLine
	AuthorDateLine
	CommitterLine
	CommitterDateLine
	MessageStartLine
	MessageLine
	MessageEndLine
	NotesStartLine
	NotesLine
	NotesEndLine
	DiffLine
	ModeLine
	IndexLine
	FromFileLine
	ToFileLine
	BinaryFileLine
	HunkLineNumberLine
	HunkContentLine
	ParseFailure
)

func (state ParseState) String() string {
	return [...]string{
		"Initial",
		"CommitLine",
		"MergeLine",
		"AuthorLine",
		"AuthorDateLine",
		"CommitterLine",
		"CommitterDateLine",
		"MessageStartLine",
		"MessageLine",
		"MessageEndLine",
		"NotesStartLine",
		"NotesLine",
		"NotesEndLine",
		"DiffLine",
		"ModeLine",
		"IndexLine",
		"FromFileLine",
		"ToFileLine",
		"BinaryFileLine",
		"HunkLineNumberLine",
		"HunkContentLine",
		"ParseFailure",
	}[state]
}

// UseCustomContentWriter sets useCustomContentWriter option.
func UseCustomContentWriter() Option {
	return func(parser *Parser) { parser.useCustomContentWriter = true }
}

// WithMaxDiffSize sets maxDiffSize option. Diffs larger than maxDiffSize will
// be truncated.
func WithMaxDiffSize(maxDiffSize int64) Option {
	return func(parser *Parser) {
		parser.maxDiffSize = maxDiffSize
	}
}

// WithMaxCommitSize sets maxCommitSize option. Commits larger than maxCommitSize
// will be put in the commit channel and additional diffs will be added to a
// new commit.
func WithMaxCommitSize(maxCommitSize int64) Option {
	return func(parser *Parser) {
		parser.maxCommitSize = maxCommitSize
	}
}

// WithWaitDelay sets the waitDelay option. This specifies how long to wait after
// context cancellation before forcefully killing git processes.
func WithWaitDelay(waitDelay time.Duration) Option {
	return func(parser *Parser) {
		parser.waitDelay = waitDelay
	}
}

// Option is used for adding options to Config.
type Option func(*Parser)

// NewParser creates a GitParse config from options and sets defaults.
func NewParser(options ...Option) *Parser {
	parser := &Parser{
		dateFormat:    defaultDateFormat,
		maxDiffSize:   defaultMaxDiffSize,
		maxCommitSize: defaultMaxCommitSize,
		waitDelay:     defaultWaitDelay,
	}
	for _, option := range options {
		option(parser)
	}
	return parser
}

// gitArgs keeps the args we use for git calls organized, since we run git in
// different ways and in several places for RepoPath and repoPathLowMemory.
type gitArgs struct {
	env    []string
	global []string
	log    []string
	show   []string
	paths  []string

	// failures collects the errors of git processes that start and then fail.
	// When it is nil those errors are only logged.
	failures *walkFailures
}

// walkFailures collects errors from the goroutines that run git. Each error is
// added before the channel fed by that git is closed, so whoever has read the
// channel to its end sees them all. A nil *walkFailures keeps nothing.
type walkFailures struct {
	mu  sync.Mutex
	err error
}

// add keeps err, unless ctx has ended and git was simply stopped with it.
func (f *walkFailures) add(ctx context.Context, err error) {
	if f == nil || common.IsDone(ctx) {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.err = errors.Join(f.err, err)
}

func (f *walkFailures) get() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.err
}

// RepoPath scans a git repo at the given path `source`.  It returns a channel
// of *[Diff], generated by parsing the output of one or more git calls, or an
// error.  Parsing continues async and the channel is closed when complete.
//
// `head` and `base` are optional commit hashes or refs.  When neither are
// given, git's `--all` is used, all commits reachable from any head.
// Otherwise, `head` is the starting point for the scan.
//
// When `base` is provided, no commits reachable from base (ancestors) are
// returned, which is used for our CLI option `--since-commit`.  So with both,
// we pass the range `base..head` to git, ie a feature branch scan.
//
// If `base` is given without `head`, you get a scan of all heads but nothing
// reachable from base.  One could picture scanning multiple release or feature
// branches but skipping a rescan of very old and stable common ancestors.
//
// `excludedGlobs` is a list of globs whose file matches should be excluded
// from the output and thus the scan.  This is also handled by git (see
// prepGitArgs), and a commit that includes an excluded file will only
// exclude that file's content, with the rest of the commit intact.
func (c *Parser) RepoPath(
	ctx context.Context,
	source string,
	head string,
	base string,
	excludedGlobs []string,
	isBare bool,
) (chan *Diff, error) {
	args := c.prepGitArgs(source, head, base, excludedGlobs, isBare)

	if head == "" && c.useHeadFirst() && resolvesToCommit(ctx, args, "HEAD") {
		first := c.prepGitArgs(source, "HEAD", base, excludedGlobs, isBare)
		// args.log selects every ref, so this leaves what HEAD does not reach.
		args.log = append(args.log, "^HEAD")
		return c.walksInOrder(ctx, first, args)
	}
	return c.walk(ctx, args)
}

// walk returns the diffs of the commits args selects.
func (c *Parser) walk(ctx context.Context, args gitArgs) (chan *Diff, error) {
	// useLowMemoryScan sets the scan to optimize for limited memory potentially at the cost of speed
	if c.useLowMemoryScan() {
		return c.repoPathLowMemory(ctx, args)
	}

	showCmd := exec.CommandContext(ctx,
		"git",
		slices.Concat(args.global, []string{"log"}, args.show, args.log, args.paths)...,
	)
	showCmd.Env = args.env

	return c.executeCommand(ctx, showCmd, false, args.failures)
}

// walksInOrder hands on every diff from the first walk, then every diff from the
// rest. If either walk fails after this returns, everything else is still walked,
// and the error arrives as the Err of a last Diff.
func (c *Parser) walksInOrder(ctx context.Context, first, rest gitArgs) (chan *Diff, error) {
	failures := &walkFailures{}
	first.failures, rest.failures = failures, failures

	firstDiffs, err := c.walk(ctx, first)
	if err != nil {
		return nil, err
	}

	diffChan := make(chan *Diff, 64)
	go func() {
		defer common.RecoverWithExit(ctx)
		defer close(diffChan)

		if !forwardDiffs(ctx, firstDiffs, diffChan) {
			return
		}
		restDiffs, err := c.walk(ctx, rest)
		if err != nil {
			failures.add(ctx, err)
		} else if !forwardDiffs(ctx, restDiffs, diffChan) {
			return
		}
		if err := failures.get(); err != nil {
			err = fmt.Errorf("failed to walk all of the history: %w", err)
			_ = common.CancellableWrite(ctx, diffChan, &Diff{Err: err})
		}
	}()
	return diffChan, nil
}

// forwardDiffs copies in to out until in is closed. If ctx ends first, it keeps
// reading in so the parser feeding it can finish, and returns false.
func forwardDiffs(ctx context.Context, in <-chan *Diff, out chan<- *Diff) bool {
	for d := range in {
		if err := common.CancellableWrite(ctx, out, d); err != nil {
			_ = d.Discard()
			for d := range in {
				_ = d.Discard()
			}
			return false
		}
	}
	return true
}

// resolvesToCommit reports whether rev names a commit in the repository args
// points at. HEAD does not in an empty repository.
func resolvesToCommit(ctx context.Context, args gitArgs, rev string) bool {
	cmd := exec.CommandContext(ctx, "git",
		slices.Concat(args.global, []string{"rev-parse", "--verify", "--quiet", rev + "^{commit}"})...)
	cmd.Env = args.env
	return cmd.Run() == nil
}

func (c *Parser) repoPathLowMemory(ctx context.Context, args gitArgs) (chan *Diff, error) {
	commitGroups, err := c.enumerateCommits(ctx, args)
	if err != nil {
		return nil, err
	}

	// c.executeCommand returns a channel that is later closed by a
	// different goroutine after the command finishes, but we're not
	// running a single command anymore. we'll use a channel of channels to
	// reduce back to one channel we return to our caller.  Unbuffered so
	// we have at most one git log running and one git log draining.
	diffGroups := make(chan chan *Diff)
	go func() {
		defer common.RecoverWithExit(ctx)
		defer close(diffGroups)

		for group := range commitGroups {
			if common.IsDone(ctx) {
				return
			}

			// `git log` over an explicit list, not `git show`. The two print the
			// same thing for ordinary commits, but only log applies --diff-filter
			// to whole commits, so this is what keeps the set of scanned commits
			// the same as the single-command form.
			logCmd := exec.CommandContext(ctx,
				"git",
				slices.Concat(
					args.global, []string{"log"}, args.show,
					[]string{
						// Keep the commits in the order rev-list gave them. Plain
						// --no-walk would re-sort each group by commit date, which
						// scrambles the order across groups.
						"--no-walk=unsorted",
						// Hashes come in on stdin, so the group size is ours to pick.
						"--stdin",
					},
					args.paths,
				)...,
			)
			logCmd.Env = args.env
			logCmd.Stdin = strings.NewReader(strings.Join(group, "\n") + "\n")

			diffGroup, err := c.executeCommand(ctx, logCmd, false, args.failures)
			if err != nil {
				args.failures.add(ctx, err)
				ctx.Logger().Error(err, "Error executing git log for commit group.")
				return
			}
			err = common.CancellableWrite(ctx, diffGroups, diffGroup)
			if err != nil {
				ctx.Logger().Error(err, "git log iteration cancelled")
				return
			}
		}
	}()

	// and this is the single channel we're responsible for returning and
	// closing.
	diffChan := make(chan *Diff)
	go func() {
		defer common.RecoverWithExit(ctx)
		defer close(diffChan)

		var err error
		for groupdiffs := range diffGroups {
			for diff := range groupdiffs {
				err = common.CancellableWrite(ctx, diffChan, diff)
				if err != nil {
					return // context cancel
				}
			}
		}
	}()

	return diffChan, nil
}

// useLowMemoryScan returns whether or not to use low-memory scan mode, scans
// with many smaller invocations of git rather than one large `git log`.
// Outside tests it is controlled by a feature flag for now.
func (c *Parser) useLowMemoryScan() bool {
	return c.lowMemoryScan || feature.UseGitLowMemoryScan.Load()
}

// useHeadFirst returns whether a scan of every ref walks the commits reachable
// from HEAD first, then the commits only other refs reach. The commits are the same,
// in a different order. When each change is scanned only once, this keeps a change
// that is on the default branch at its default-branch commit, rather than at a newer
// copy on a pull request ref.
func (c *Parser) useHeadFirst() bool {
	return c.headFirst || feature.GitScanChangesOnce.Load()
}

// commitGroupSize returns the group size to use for lowMemoryScan, the number
// of commits requested from git at a time.
func (c *Parser) commitGroupSize() int {
	if c.groupSize > 0 {
		return c.groupSize
	}
	if size := feature.GitLowMemoryScanGroupSize.Load(); size > 0 {
		return int(size)
	}
	return logGroupSize
}

func (c *Parser) enumerateCommits(ctx context.Context, args gitArgs) (chan []string, error) {
	// args.log holds only the options that choose commits, so it can go to rev-list
	// as-is. Diff options live in args.show and rev-list would reject them.
	cmd := exec.CommandContext(ctx,
		"git", slices.Concat(
			args.global, []string{"rev-list"},
			args.log,
			args.paths,
		)...)
	cmd.WaitDelay = c.waitDelay
	cmd.Env = args.env

	// Keep stderr, because it carries the reason a bad ref or a broken repo failed.
	var stderr strings.Builder
	cmd.Stderr = &stderr

	stdOut, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}

	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("failed to execute git rev-list: %w", err)
	}

	// Wait for the first byte before returning. A bad revision makes rev-list fail
	// immediately, and this is the last moment we can hand that back to the caller as
	// an error. Reporting it any later means closing the channel instead, and a typo in
	// a branch name then looks exactly like an empty repository.
	reader := bufio.NewReader(stdOut)
	if _, err := reader.Peek(1); err != nil {
		if waitErr := cmd.Wait(); waitErr != nil {
			return nil, fmt.Errorf("failed to list commits: %w: %s", waitErr, strings.TrimSpace(stderr.String()))
		}
		if !errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("failed to read commit list: %w", err)
		}

		// git was happy and printed nothing, so there is genuinely nothing to scan.
		empty := make(chan []string)
		close(empty)
		return empty, nil
	}

	commitGroups := make(chan []string)
	go func() {
		defer close(commitGroups)
		defer func() {
			if err := cmd.Wait(); err != nil {
				reason := strings.TrimSpace(stderr.String())
				ctx.Logger().Error(err, "git rev-list exited with error", "stderr", reason)
				args.failures.add(ctx, fmt.Errorf("git rev-list: %w: %s", err, reason))
			}
		}()

		s := bufio.NewScanner(reader)
		groupSize := c.commitGroupSize()
		commitGroup := make([]string, 0, groupSize)
		for s.Scan() && !common.IsDone(ctx) {
			commitGroup = append(commitGroup, s.Text())
			if len(commitGroup) < groupSize {
				continue
			}
			if err := common.CancellableWrite(ctx, commitGroups, commitGroup); err != nil {
				ctx.Logger().Error(err, "git rev-list stopping early")
				return
			}
			commitGroup = make([]string, 0, groupSize)
		}

		// The last group is almost never exactly full.
		if len(commitGroup) != 0 {
			if err := common.CancellableWrite(ctx, commitGroups, commitGroup); err != nil {
				ctx.Logger().Error(err, "failed to flush last commit group")
			}
		}

		if err := s.Err(); err != nil {
			ctx.Logger().Error(err, "error reading commit list")
			args.failures.add(ctx, fmt.Errorf("error reading commit list: %w", err))
		}
	}()

	return commitGroups, nil
}

func (c *Parser) prepGitArgs(source string, head string, base string, excludedGlobs []string, isBare bool) gitArgs {
	// Full-history scans skip deletions; a diff scan must report every change in the range.
	abbreviatedLog := base == ""

	args := gitArgs{
		global: []string{
			"-C", source,
		},
		log: []string{
			// https://git-scm.com/docs/git-log#Documentation/git-log.txt---full-history
			"--full-history",
		},
		show: []string{
			// https://git-scm.com/docs/git-show#Documentation/git-show.txt---patch
			"--patch",
			// https://git-scm.com/docs/git-log#Documentation/git-log.txt---dateformat
			"--date=iso-strict",
			// https://git-scm.com/docs/git-show#_pretty_formats
			"--pretty=fuller",
			// https://git-scm.com/docs/git-show#Documentation/git-show.txt---notesref
			"--notes",
			// Print full blob names on the index line, so binary files can be read by name.
			"--full-index",
		},
		// Without the --, git refuses a revision that is also the name of a file,
		// such as a file called HEAD.
		paths: []string{"--"},
	}

	if abbreviatedLog {
		// Only in show. args.log holds the options that choose commits, and it is
		// also what the lower-memory scan hands to `git rev-list`, which rejects diff
		// options outright. Leaving it out costs nothing: rev-list then lists a few
		// commits whose diffs are all filtered away, and the `git log` that generates
		// the patches drops those commits itself, exactly as the single-command form
		// does.
		// https://git-scm.com/docs/git-show#Documentation/git-show.txt---diff-filterACDMRTUXB
		args.show = append(args.show, "--diff-filter=AM")
	}

	// The positive end of the walk, kept last before the -- (not required but
	// sensible). With no head every ref is walked, so a base-only scan is
	// `--all ^base`: everything since base on any branch, not just the checked
	// out one. The pre-commit hook wants the empty HEAD..HEAD range and passes
	// HEAD as both ends itself (see the isPreCommitHook override in main.go).
	// https://git-scm.com/docs/git-log#Documentation/git-log.txt---all
	switch {
	case head != "":
		args.log = append(args.log, head)
	default:
		args.log = append(args.log, "--all")
	}

	// `head ^base` is base..head. Keeping the two revisions as separate args
	// means head is always the positive end of the range and the base is
	// never spliced into a string git has to parse.
	// https://git-scm.com/docs/gitrevisions#_specifying_ranges
	if base != "" {
		args.log = append(args.log, "^"+base)
	}

	// Pathspecs live in their own slice so `--` always trails every revision.
	if len(excludedGlobs) != 0 {
		args.paths = append(args.paths, ".")
		for _, glob := range excludedGlobs {
			// This is not directly doc'd but added in git 1.9.0 and found in pathspec.c
			args.paths = append(args.paths, ":(exclude)"+glob)
		}
	}

	if env, err := CommandEnv(source, isBare); err == nil {
		args.env = env
	}
	return args
}

// CommandEnv returns the environment for a git command run against repoPath.
// It replaces the process environment instead of adding to it, so an exported
// GIT_DIR or GIT_TRACE cannot redirect or pollute the command. Every git
// command that must see the same history as the scan should use it.
func CommandEnv(repoPath string, isBare bool) ([]string, error) {
	absPath, err := filepath.Abs(repoPath)
	if err != nil {
		return nil, fmt.Errorf("unable to resolve repository path: %w", err)
	}
	if !isBare {
		return []string{"GIT_DIR=" + filepath.Join(absPath, ".git")}, nil
	}

	env := []string{"GIT_DIR=" + absPath}
	// We need those variables to handle incoming commits
	// while using trufflehog in pre-receive hooks
	for _, key := range []string{"GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES"} {
		if value := os.Getenv(key); value != "" {
			env = append(env, key+"="+value)
		}
	}
	return env, nil
}

// Staged parses the output of the `git diff` command for the `source` path.
func (c *Parser) Staged(ctx context.Context, source string) (chan *Diff, error) {
	// Provide the --cached flag to diff to get the diff of the staged changes.
	args := []string{"-C", source, "diff", "-p", "--cached", "--full-history", "--diff-filter=AM", "--date=iso-strict"}

	cmd := exec.CommandContext(ctx, "git", args...)

	if env, err := CommandEnv(source, false); err == nil {
		cmd.Env = env
	}

	return c.executeCommand(ctx, cmd, true, nil)
}

// executeCommand runs an exec.Cmd, reads stdout and stderr, and waits for the Cmd to complete.
// waitDelay specifies how long to wait after context cancellation before forcefully killing the process.
// If the Cmd fails after it started, the error goes to failures.
func (c *Parser) executeCommand(ctx context.Context, cmd *exec.Cmd, isStaged bool, failures *walkFailures) (chan *Diff, error) {
	diffChan := make(chan *Diff, 64)

	stdOut, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	stdErr, stdErrWriter := io.Pipe()
	cmd.Stderr = stdErrWriter

	// Set WaitDelay to allow the command additional time to exit after context cancellation
	cmd.WaitDelay = c.waitDelay

	err = cmd.Start()
	if err != nil {
		return nil, err
	}

	// git says why it failed on the last line it prints to stderr.
	var lastStdErr string
	stdErrDone := make(chan struct{})
	go func() {
		defer close(stdErrDone)
		scanner := bufio.NewScanner(stdErr)
		for scanner.Scan() {
			lastStdErr = scanner.Text()
			ctx.Logger().V(2).Info(lastStdErr)
		}
		// The scanner stops at a very long line. Keep reading so git never blocks.
		_, _ = io.Copy(io.Discard, stdErr)
	}()

	go func() {
		defer close(diffChan)
		c.parse(ctx, stdOut, diffChan, isStaged)
		if err := stdOut.Close(); err != nil {
			ctx.Logger().V(2).Info("Error closing git stdout pipe.", "error", err)
		}
		err := cmd.Wait()
		_ = stdErrWriter.Close()
		<-stdErrDone
		if err != nil {
			ctx.Logger().V(2).Info("Error waiting for git command to complete.", "error", err)
			failures.add(ctx, fmt.Errorf("git log: %w: %s", err, lastStdErr))
		}
	}()

	return diffChan, nil
}

// FromReader parses git output into diffChan, and closes diffChan at the end.
func (c *Parser) FromReader(ctx context.Context, stdOut io.Reader, diffChan chan *Diff, isStaged bool) {
	defer close(diffChan)
	c.parse(ctx, stdOut, diffChan, isStaged)
}

func (c *Parser) parse(ctx context.Context, stdOut io.Reader, diffChan chan *Diff, isStaged bool) {
	outReader := bufio.NewReader(stdOut)
	var (
		currentCommit *Commit

		totalLogSize int
	)
	latestState := Initial

	diff := func(c *Commit, opts ...diffOption) *Diff {
		opts = append(opts, withCustomContentWriter(bufferwriter.New()))
		return newDiff(c, opts...)
	}
	if c.useCustomContentWriter {
		diff = func(c *Commit, opts ...diffOption) *Diff {
			opts = append(opts, withCustomContentWriter(bufferedfilewriter.New()))
			return newDiff(c, opts...)
		}
	}
	currentDiff := diff(currentCommit)

	defer common.RecoverWithExit(ctx)
	for !common.IsDone(ctx) {

		line, err := outReader.ReadBytes([]byte("\n")[0])
		if err != nil && len(line) == 0 {
			break
		}

		switch {
		case isCommitLine(isStaged, latestState, line):
			latestState = CommitLine

			// If there is a currentDiff, add it to currentCommit.
			if currentDiff.Len() > 0 || currentDiff.IsBinary {
				if err := currentDiff.finalize(); err != nil {
					ctx.Logger().Error(
						err,
						"failed to finalize diff",
						"commit", currentCommit.Hash,
						"diff", currentDiff.PathB,
						"size", currentDiff.Len(),
						"latest_state", latestState.String(),
					)
				}
				diffChan <- currentDiff
				currentCommit.Size += currentDiff.Len()
				currentCommit.hasDiffs = true
			}
			// If there is a currentCommit, send it to the channel.
			if currentCommit != nil {
				totalLogSize += currentCommit.Size
				if !currentCommit.hasDiffs {
					// Initialize an empty Diff instance associated with the given commit.
					// Since this diff represents "no changes", we only need to set the commit.
					// This is required to ensure commits that have no diffs are still processed.
					diffChan <- &Diff{Commit: currentCommit}
				}
			}

			// Create a new currentDiff and currentCommit
			currentCommit = &Commit{Message: strings.Builder{}}
			currentDiff = diff(currentCommit)
			// Check that the commit line contains a hash and set it.
			if len(line) >= 47 {
				currentCommit.Hash = string(line[7:47])
			}
		case isMergeLine(isStaged, latestState, line):
			latestState = MergeLine
		case isAuthorLine(isStaged, latestState, line):
			latestState = AuthorLine
			currentCommit.Author = strings.TrimSpace(string(line[8:]))
		case isAuthorDateLine(isStaged, latestState, line):
			latestState = AuthorDateLine

			date, err := time.Parse(c.dateFormat, strings.TrimSpace(string(line[12:])))
			if err != nil {
				ctx.Logger().Error(err, "failed to parse commit date", "commit", currentCommit.Hash, "latestState", latestState.String())
				latestState = ParseFailure
				continue
			}
			currentCommit.Date = date
		case isCommitterLine(isStaged, latestState, line):
			latestState = CommitterLine
			currentCommit.Committer = strings.TrimSpace(string(line[8:]))
		case isCommitterDateLine(isStaged, latestState, line):
			latestState = CommitterDateLine
			// NoOp
		case isMessageStartLine(isStaged, latestState, line):
			latestState = MessageStartLine
			// NoOp
		case isMessageLine(isStaged, latestState, line):
			latestState = MessageLine
			currentCommit.Message.Write(line[4:]) // Messages are indented by 4 spaces.

		case isMessageEndLine(isStaged, latestState, line):
			latestState = MessageEndLine
			// NoOp
		case isNotesStartLine(isStaged, latestState, line):
			latestState = NotesStartLine

			currentCommit.Message.WriteString("\n")
			currentCommit.Message.Write(line)
		case isNotesLine(isStaged, latestState, line):
			latestState = NotesLine
			currentCommit.Message.Write(line[4:]) // Notes are indented by 4 spaces.
		case isNotesEndLine(isStaged, latestState, line):
			latestState = NotesEndLine
			// NoOp
		case isDiffLine(isStaged, latestState, line):
			latestState = DiffLine

			if currentDiff.Len() > 0 || currentDiff.IsBinary {
				if err := currentDiff.finalize(); err != nil {
					ctx.Logger().Error(err,
						"failed to finalize diff",
						"commit", currentCommit.Hash,
						"diff", currentDiff.PathB,
						"size", currentDiff.Len(),
						"latest_state", latestState.String(),
					)
				}
				diffChan <- currentDiff
				currentCommit.hasDiffs = true
			}

			// This should never be nil, but check in case the stdin stream is messed up.
			if currentCommit == nil {
				currentCommit = &Commit{}
			}
			currentDiff = diff(currentCommit)
		case isModeLine(latestState, line):
			latestState = ModeLine
			// NoOp
		case isIndexLine(latestState, line):
			latestState = IndexLine
			currentDiff.OldBlobHash, currentDiff.BlobHash = blobHashesFromIndexLine(line)
		case isBinaryLine(latestState, line):
			latestState = BinaryFileLine

			path, ok := pathFromBinaryLine(line)
			if !ok {
				err = fmt.Errorf(`expected line to match 'Binary files a/fileA and b/fileB differ', got "%s"`, line)
				ctx.Logger().Error(err, "Failed to parse BinaryFileLine")
				latestState = ParseFailure
				continue
			}

			// Don't do anything if the file is deleted. (pathA has file path, pathB is /dev/null)
			if path != "" {
				currentDiff.PathB = path
				currentDiff.IsBinary = true
			}
		case isFromFileLine(latestState, line):
			latestState = FromFileLine
			// NoOp
		case isToFileLine(latestState, line):
			latestState = ToFileLine

			path, ok := pathFromToFileLine(line)
			if !ok {
				err = fmt.Errorf(`expected line to match format '+++ b/path/to/file.go', got '%s'`, line)
				ctx.Logger().Error(err, "Failed to parse ToFileLine")
				latestState = ParseFailure
				continue
			}

			currentDiff.PathB = path
		case isHunkLineNumberLine(latestState, line):
			latestState = HunkLineNumberLine

			if currentDiff.Len() > 0 || currentDiff.IsBinary {
				if err := currentDiff.finalize(); err != nil {
					ctx.Logger().Error(
						err,
						"failed to finalize diff",
						"commit", currentCommit.Hash,
						"diff", currentDiff.PathB,
						"size", currentDiff.Len(),
						"latest_state", latestState.String(),
					)
				}
				diffChan <- currentDiff
			}
			// Each hunk becomes its own Diff, for the same file change.
			next := diff(currentCommit, withPathB(currentDiff.PathB))
			next.OldBlobHash, next.BlobHash = currentDiff.OldBlobHash, currentDiff.BlobHash
			currentDiff = next

			words := bytes.Split(line, []byte(" "))
			if len(words) >= 3 {
				startSlice := bytes.Split(words[2], []byte(","))
				lineStart, err := strconv.Atoi(string(startSlice[0]))
				if err == nil {
					currentDiff.LineStart = lineStart
				}
			}
		case isHunkContextLine(latestState, line):
			if latestState != HunkContentLine {
				latestState = HunkContentLine
			}
			// TODO: Why do we care about this? It creates empty lines in the diff. If there are no plusLines, it's just newlines.
			if err := currentDiff.write([]byte("\n")); err != nil {
				ctx.Logger().Error(err, "failed to write to diff")
			}
		case isHunkPlusLine(latestState, line):
			if latestState != HunkContentLine {
				latestState = HunkContentLine
			}

			if err := currentDiff.write(line[1:]); err != nil {
				ctx.Logger().Error(err, "failed to write to diff")
			}
			// NoOp. We only care about additions.
		case isHunkMinusLine(latestState, line),
			isHunkNewlineWarningLine(latestState, line),
			isHunkEmptyLine(latestState, line):
			if latestState != HunkContentLine {
				latestState = HunkContentLine
			}
			// NoOp
		case isCommitSeparatorLine(latestState, line):
			// NoOp
		default:
			// Skip ahead until we find the next diff or commit.
			if latestState == ParseFailure {
				continue
			}

			// Here be dragons...
			// Build an informative error message.
			err := fmt.Errorf(`invalid line "%s" after state "%s"`, line, latestState)
			var logger logr.Logger
			if currentCommit != nil && currentCommit.Hash != "" {
				logger = ctx.Logger().WithValues("commit", currentCommit.Hash)
			} else {
				logger = ctx.Logger()
			}
			logger.Error(err, "failed to parse Git input. Recovering at the latest commit or diff...")

			latestState = ParseFailure
		}

		if int64(currentDiff.Len()) > c.maxDiffSize {
			ctx.Logger().V(2).Info(fmt.Sprintf(
				"Diff for %s exceeded MaxDiffSize(%d)", currentDiff.PathB, c.maxDiffSize,
			))
			break
		}
	}
	cleanupParse(ctx, currentCommit, currentDiff, diffChan, &totalLogSize)

	ctx.Logger().V(2).Info("finished parsing git log.", "total_log_size", totalLogSize)
}

func isMergeLine(isStaged bool, latestState ParseState, line []byte) bool {
	if isStaged || latestState != CommitLine {
		return false
	}
	if len(line) > 6 && bytes.Equal(line[:6], []byte("Merge:")) {
		return true
	}
	return false
}

// commit 7a95bbf0199e280a0e42dbb1d1a3f56cdd0f6e05
func isCommitLine(isStaged bool, latestState ParseState, line []byte) bool {
	if isStaged || (latestState != Initial &&
		latestState != MessageStartLine &&
		latestState != MessageEndLine &&
		latestState != ModeLine &&
		latestState != IndexLine &&
		latestState != BinaryFileLine &&
		latestState != ToFileLine &&
		latestState != HunkContentLine &&
		latestState != ParseFailure) {
		return false
	}

	if len(line) > 7 && bytes.Equal(line[:7], []byte("commit ")) {
		return true
	}
	return false
}

// Author: Bill Rich <bill.rich@trufflesec.com>
func isAuthorLine(isStaged bool, latestState ParseState, line []byte) bool {
	if isStaged || (latestState != CommitLine && latestState != MergeLine) {
		return false
	}
	if len(line) > 8 && bytes.Equal(line[:7], []byte("Author:")) {
		return true
	}
	return false
}

// AuthorDate: 2021-08-10T15:20:40+01:00
func isAuthorDateLine(isStaged bool, latestState ParseState, line []byte) bool {
	if isStaged || latestState != AuthorLine {
		return false
	}
	if len(line) > 10 && bytes.Equal(line[:11], []byte("AuthorDate:")) {
		return true
	}
	return false
}

// Commit: Bill Rich <bill.rich@trufflesec.com>
func isCommitterLine(isStaged bool, latestState ParseState, line []byte) bool {
	if isStaged || latestState != AuthorDateLine {
		return false
	}
	if len(line) > 8 && bytes.Equal(line[:7], []byte("Commit:")) {
		return true
	}
	return false
}

// CommitDate: Wed Apr 17 19:59:28 2024 -0400
func isCommitterDateLine(isStaged bool, latestState ParseState, line []byte) bool {
	if isStaged || latestState != CommitterLine {
		return false
	}
	if len(line) > 10 && bytes.Equal(line[:11], []byte("CommitDate:")) {
		return true
	}
	return false
}

// Line directly after CommitterDate with only a newline.
func isMessageStartLine(isStaged bool, latestState ParseState, line []byte) bool {
	if isStaged || latestState != CommitterDateLine {
		return false
	}
	// TODO: Improve the implementation of this and isMessageEndLine
	if len(strings.TrimRight(string(line[:]), "\r\n")) == 0 {
		return true
	}
	return false
}

// Line that starts with 4 spaces
func isMessageLine(isStaged bool, latestState ParseState, line []byte) bool {
	if isStaged || (latestState != MessageStartLine && latestState != MessageLine) {
		return false
	}
	if len(line) > 4 && bytes.Equal(line[:4], []byte("    ")) {
		return true
	}
	return false
}

// Line directly after MessageLine with only a newline.
func isMessageEndLine(isStaged bool, latestState ParseState, line []byte) bool {
	if isStaged || latestState != MessageLine {
		return false
	}
	if len(strings.TrimRight(string(line[:]), "\r\n")) == 0 {
		return true
	}
	return false
}

// `Notes:` or `Notes (context):`
// See https://tylercipriani.com/blog/2022/11/19/git-notes-gits-coolest-most-unloved-feature/
func isNotesStartLine(isStaged bool, latestState ParseState, line []byte) bool {
	if isStaged || latestState != MessageEndLine {
		return false
	}
	if len(line) > 5 && bytes.Equal(line[:5], []byte("Notes")) {
		return true
	}
	return false
}

// Line after NotesStartLine that starts with 4 spaces
func isNotesLine(isStaged bool, latestState ParseState, line []byte) bool {
	if isStaged || (latestState != NotesStartLine && latestState != NotesLine) {
		return false
	}
	if len(line) > 4 && bytes.Equal(line[:4], []byte("    ")) {
		return true
	}
	return false
}

// Line directly after NotesLine with only a newline.
func isNotesEndLine(isStaged bool, latestState ParseState, line []byte) bool {
	if isStaged || latestState != NotesLine {
		return false
	}
	if len(strings.TrimRight(string(line[:]), "\r\n")) == 0 {
		return true
	}
	return false
}

// diff --git a/internal/addrs/move_endpoint_module.go b/internal/addrs/move_endpoint_module.go
func isDiffLine(isStaged bool, latestState ParseState, line []byte) bool {
	if latestState != MessageStartLine &&
		latestState != MessageEndLine &&
		latestState != NotesEndLine &&
		latestState != BinaryFileLine &&
		latestState != ModeLine &&
		latestState != IndexLine &&
		latestState != HunkContentLine &&
		latestState != ParseFailure {
		if !isStaged || latestState != Initial {
			return false
		}
	}
	if len(line) > 11 && bytes.Equal(line[:11], []byte("diff --git ")) {
		return true
	}
	return false
}

// old mode 100644
// new mode 100755
// new file mode 100644
// similarity index 100%
// rename from old.txt
// rename to new.txt
// deleted file mode 100644
func isModeLine(latestState ParseState, line []byte) bool {
	if latestState != DiffLine && latestState != ModeLine {
		return false
	}
	// This could probably be better written.
	if (len(line) > 17 && bytes.Equal(line[:17], []byte("deleted file mode"))) ||
		(len(line) > 16 && bytes.Equal(line[:16], []byte("similarity index"))) ||
		(len(line) > 13 && bytes.Equal(line[:13], []byte("new file mode"))) ||
		(len(line) > 11 && bytes.Equal(line[:11], []byte("rename from"))) ||
		(len(line) > 9 && bytes.Equal(line[:9], []byte("rename to"))) ||
		(len(line) > 8 && bytes.Equal(line[:8], []byte("old mode"))) ||
		(len(line) > 8 && bytes.Equal(line[:8], []byte("new mode"))) {
		return true
	}
	return false
}

// index 1ed6fbee1..aea1e643a 100644
// index 00000000..e69de29b
func isIndexLine(latestState ParseState, line []byte) bool {
	if latestState != DiffLine && latestState != ModeLine {
		return false
	}
	if len(line) > 6 && bytes.Equal(line[:6], []byte("index ")) {
		return true
	}
	return false
}

// blobHashesFromIndexLine returns the old and new blob names from a line like
// "index 1a2b..3c4d 100644". Each is "" unless it is full length (SHA-1 or
// SHA-256) and not all zeros, which git prints for a side that does not exist.
func blobHashesFromIndexLine(line []byte) (oldHash, newHash string) {
	fields := bytes.Fields(line[len("index "):])
	if len(fields) == 0 {
		return "", ""
	}
	before, after, ok := bytes.Cut(fields[0], []byte(".."))
	if !ok {
		return "", ""
	}
	return fullBlobHash(before), fullBlobHash(after)
}

// fullBlobHash returns name as a string if it is a full, non-zero object name.
func fullBlobHash(name []byte) string {
	if len(name) != 40 && len(name) != 64 {
		return ""
	}
	allZero := true
	for _, c := range name {
		switch {
		case c == '0':
		case ('1' <= c && c <= '9') || ('a' <= c && c <= 'f'):
			allZero = false
		default:
			return ""
		}
	}
	if allZero {
		return ""
	}
	return string(name)
}

// Binary files /dev/null and b/plugin.sig differ
func isBinaryLine(latestState ParseState, line []byte) bool {
	if latestState != IndexLine {
		return false
	}
	if len(line) > 7 && bytes.Equal(line[:6], []byte("Binary")) {
		return true
	}
	return false
}

// Get the b/ file path. Ignoring the edge case of files having `and /b` in the name for simplicity.
func pathFromBinaryLine(line []byte) (string, bool) {
	if bytes.Contains(line, []byte("and /dev/null")) {
		return "", true
	}

	var (
		path string
		err  error
	)
	if _, after, ok := bytes.Cut(line, []byte(" and b/")); ok {
		// drop the " differ\n"
		path = string(after[:len(after)-8])
	} else if _, after, ok = bytes.Cut(line, []byte(` and "b/`)); ok {
		// Edge case where the path is quoted.
		// https://github.com/trufflesecurity/trufflehog/issues/2384

		// Drop the `" differ\n` and handle escaped characters in the path.
		// e.g., "\342\200\224" instead of "—".
		// See https://github.com/trufflesecurity/trufflehog/issues/2418
		path, err = strconv.Unquote(`"` + string(after[:len(after)-9]) + `"`)
		if err != nil {
			return "", false
		}
	} else {
		// Unknown format.
		return "", false
	}

	return path, true
}

// --- a/internal/addrs/move_endpoint_module.go
// --- /dev/null
func isFromFileLine(latestState ParseState, line []byte) bool {
	if latestState != IndexLine && latestState != ModeLine {
		return false
	}
	if len(line) >= 6 && bytes.Equal(line[:4], []byte("--- ")) {
		return true
	}
	return false
}

// +++ b/internal/addrs/move_endpoint_module.go
func isToFileLine(latestState ParseState, line []byte) bool {
	if latestState != FromFileLine {
		return false
	}
	if len(line) >= 6 && bytes.Equal(line[:4], []byte("+++ ")) {
		return true
	}
	return false
}

// Get the b/ file path.
func pathFromToFileLine(line []byte) (string, bool) {
	// Normalize paths, as they can end in `\n`, `\t\n`, etc.
	// See https://github.com/trufflesecurity/trufflehog/issues/1060
	line = bytes.TrimSpace(line)

	// File was deleted.
	if bytes.Equal(line, []byte("+++ /dev/null")) {
		return "", true
	}

	var (
		path string
		err  error
	)
	if _, after, ok := bytes.Cut(line, []byte("+++ b/")); ok {
		path = string(after)
	} else if _, after, ok = bytes.Cut(line, []byte(`+++ "b/`)); ok {
		// Edge case where the path is quoted.
		// e.g., `+++ "b/C++/1 \320\243\321\200\320\276\320\272/B.c"`

		// Drop the trailing `"` and handle escaped characters in the path
		// e.g., "\342\200\224" instead of "—".
		// See https://github.com/trufflesecurity/trufflehog/issues/2418
		path, err = strconv.Unquote(`"` + string(after[:len(after)-1]) + `"`)
		if err != nil {
			return "", false
		}
	} else {
		// Unknown format.
		return "", false
	}

	return path, true
}

// @@ -298 +298 @@ func maxRetryErrorHandler(resp *http.Response, err error, numTries int)
func isHunkLineNumberLine(latestState ParseState, line []byte) bool {
	if latestState != ToFileLine && latestState != HunkContentLine {
		return false
	}
	if len(line) >= 8 && bytes.Equal(line[:2], []byte("@@")) {
		return true
	}
	return false
}

// fmt.Println("ok")
// (There's a space before `fmt` that gets removed by the formatter.)
func isHunkContextLine(latestState ParseState, line []byte) bool {
	if latestState != HunkLineNumberLine && latestState != HunkContentLine {
		return false
	}
	if len(line) >= 1 && bytes.Equal(line[:1], []byte(" ")) {
		return true
	}
	return false
}

// +fmt.Println("ok")
func isHunkPlusLine(latestState ParseState, line []byte) bool {
	if latestState != HunkLineNumberLine && latestState != HunkContentLine {
		return false
	}
	if len(line) >= 1 && bytes.Equal(line[:1], []byte("+")) {
		return true
	}
	return false
}

// -fmt.Println("ok")
func isHunkMinusLine(latestState ParseState, line []byte) bool {
	if latestState != HunkLineNumberLine && latestState != HunkContentLine {
		return false
	}
	if len(line) >= 1 && bytes.Equal(line[:1], []byte("-")) {
		return true
	}
	return false
}

// \ No newline at end of file
func isHunkNewlineWarningLine(latestState ParseState, line []byte) bool {
	if latestState != HunkContentLine {
		return false
	}
	if len(line) >= 27 && bytes.Equal(line[:27], []byte("\\ No newline at end of file")) {
		return true
	}
	return false
}

// Newline after hunk, or an empty line, e.g.
// +}
//
// commit 00920984e3435057f09cee5468850f7546dfa637 (tag: v3.42.0)
func isHunkEmptyLine(latestState ParseState, line []byte) bool {
	if latestState != HunkLineNumberLine && latestState != HunkContentLine {
		return false
	}
	// TODO: Can this also be `\n\r`?
	if len(line) == 1 && bytes.Equal(line[:1], []byte("\n")) {
		return true
	}
	return false
}

func isCommitSeparatorLine(latestState ParseState, line []byte) bool {
	if (latestState == ModeLine || latestState == IndexLine || latestState == BinaryFileLine || latestState == ToFileLine) &&
		len(line) == 1 && bytes.Equal(line[:1], []byte("\n")) {
		return true
	}
	return false
}

func cleanupParse(ctx context.Context, currentCommit *Commit, currentDiff *Diff, diffChan chan *Diff, totalLogSize *int) {
	if err := currentDiff.finalize(); err != nil {
		ctx.Logger().Error(err, "failed to finalize diff")
		return
	}

	// Ignore empty or binary diffs (this condition may be redundant).
	if currentDiff != nil && (currentDiff.Len() > 0 || currentDiff.IsBinary) {
		currentDiff.Commit = currentCommit
		diffChan <- currentDiff
		if currentCommit != nil {
			currentCommit.hasDiffs = true
		}
	}

	if currentCommit == nil {
		return
	}
	if totalLogSize != nil {
		*totalLogSize += currentCommit.Size
	}

	// A commit is normally finished off in the loop above, when the next commit line
	// shows up. The last commit in the stream never gets that, so it is finished here
	// instead, and it needs the same rule: a commit with no diffs of its own still has
	// a message, an author and notes worth scanning, so it goes out on its own.
	//
	// Staged diffs come through here too and carry no commit, hence the hash check.
	if !currentCommit.hasDiffs && currentCommit.Hash != "" {
		diffChan <- &Diff{Commit: currentCommit}
	}
}
