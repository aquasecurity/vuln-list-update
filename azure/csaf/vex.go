package csaf

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"io/fs"
	"log"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/cheggaaa/pb/v3"
	"github.com/samber/lo"
	"golang.org/x/sync/errgroup"
	"golang.org/x/xerrors"

	"github.com/aquasecurity/vuln-list-update/utils"
)

const (
	vexDir  = "azure-csaf-vex"
	baseURL = "https://msrc.microsoft.com/csaf/vex/"

	// platformName is the product that the packages of Azure Linux 4.0 are
	// components of. Azure Linux 3.0 and CBL-Mariner are taken from OVAL, so
	// only documents with Azure Linux 4.0 products are saved. A delta run does
	// not fetch the documents that an earlier filter skipped, so a change of
	// the filter needs a full reload. It starts when the azure-csaf-vex key is
	// removed from last_updated.json.
	platformName = "Azure Linux 4.0"

	retry       = 5
	concurrency = 5

	// timeBuffer makes a run fetch again the documents changed shortly before
	// the previous run, in case changes.csv lists them late.
	timeBuffer = 6 * time.Hour
)

// pathRegex matches document paths in index.txt and changes.csv, such as
// "2026/msrc_cve-2026-99083.json". The folder is the year MSRC published the
// document, which may differ from the CVE year. Paths are checked before they
// are used on disk, and paths that do not match are skipped.
var pathRegex = regexp.MustCompile(`^\d{4}/msrc_cve-\d{4}-\d{4,}\.json$`)

type Option func(*Config)

func WithBaseDir(dir string) Option {
	return func(c *Config) { c.baseDir = dir }
}

func WithBaseURL(url *url.URL) Option {
	return func(c *Config) { c.baseURL = url }
}

func WithRetry(retry int) Option {
	return func(c *Config) { c.retry = retry }
}

// Config fetches the MSRC CSAF VEX documents that have Azure Linux 4.0
// products. The files keep the paths of the feed, because one CVE can have
// documents in two year folders.
type Config struct {
	baseDir     string
	baseURL     *url.URL
	retry       int
	concurrency int
}

func NewConfig(opts ...Option) *Config {
	c := Config{
		baseDir:     filepath.Join(utils.VulnListDir(), vexDir),
		baseURL:     lo.Must(url.Parse(baseURL)),
		retry:       retry,
		concurrency: concurrency,
	}
	for _, o := range opts {
		o(&c)
	}
	return &c
}

// Update fetches the documents changed since the previous run, or every
// document on the first run, because the feed has no archive. It then removes
// the files of documents that index.txt no longer lists, because the feed has
// no deletions.csv and changes.csv keeps rows for such documents.
func (c *Config) Update() error {
	// The time is taken before anything is fetched, so the next run fetches
	// again the documents changed during this one.
	startedAt := time.Now().UTC()

	lastUpdated, err := utils.GetLastUpdatedDate(vexDir)
	if err != nil {
		return xerrors.Errorf("failed to get last updated date: %w", err)
	}

	index, err := c.fetchIndex()
	if err != nil {
		return xerrors.Errorf("failed to fetch index.txt: %w", err)
	}

	var paths []string
	if lastUpdated.Unix() == 0 {
		log.Printf("Fetching all %d MSRC CSAF VEX documents", len(index))
		if err = os.RemoveAll(c.baseDir); err != nil {
			return xerrors.Errorf("failed to remove %s: %w", c.baseDir, err)
		}
		paths = slices.Sorted(maps.Keys(index))
	} else {
		since := lastUpdated.Add(-timeBuffer)
		paths, err = c.fetchChanges(since, index)
		if err != nil {
			return xerrors.Errorf("failed to fetch changes.csv: %w", err)
		}
		log.Printf("Fetching %d MSRC CSAF VEX documents changed since %s", len(paths), since.Format(time.RFC3339))
	}

	if err = c.fetchDocuments(paths); err != nil {
		return xerrors.Errorf("failed to fetch documents: %w", err)
	}

	if err = c.removeUnlisted(index); err != nil {
		return xerrors.Errorf("failed to remove documents missing from index.txt: %w", err)
	}

	if err = utils.SetLastUpdatedDate(vexDir, startedAt); err != nil {
		return xerrors.Errorf("failed to set last updated date: %w", err)
	}
	return nil
}

func (c *Config) fetchIndex() (map[string]bool, error) {
	b, err := c.fetch("index.txt")
	if err != nil {
		return nil, err
	}

	index := make(map[string]bool)
	for line := range strings.Lines(string(b)) {
		path := strings.TrimSpace(line)
		if path == "" {
			continue
		}
		if !pathRegex.MatchString(path) {
			log.Printf("Skipping invalid path in index.txt: %q", path)
			continue
		}
		index[path] = true
	}
	// An empty index.txt would make removeUnlisted delete every file, and
	// the documents would not come back until they change again.
	if len(index) == 0 {
		return nil, xerrors.New("index.txt lists no documents")
	}
	return index, nil
}

// fetchChanges returns the paths of the documents that changed after since
// and that index.txt lists.
func (c *Config) fetchChanges(since time.Time, index map[string]bool) ([]string, error) {
	b, err := c.fetch("changes.csv")
	if err != nil {
		return nil, err
	}

	records, err := csv.NewReader(bytes.NewReader(b)).ReadAll()
	if err != nil {
		return nil, xerrors.Errorf("failed to read CSV: %w", err)
	}

	var paths []string
	for _, record := range records {
		if len(record) != 2 {
			return nil, xerrors.Errorf("invalid CSV record: expected 2 fields, got %d", len(record))
		}
		path := record[0]
		changedAt, err := time.Parse(time.RFC3339, record[1])
		if err != nil {
			return nil, xerrors.Errorf("failed to parse timestamp %q: %w", record[1], err)
		}
		if changedAt.After(since) && index[path] {
			paths = append(paths, path)
		}
	}
	return lo.Uniq(paths), nil
}

func (c *Config) fetchDocuments(paths []string) error {
	g, ctx := errgroup.WithContext(context.Background())
	g.SetLimit(c.concurrency)

	bar := pb.StartNew(len(paths))
	for _, path := range paths {
		if ctx.Err() != nil {
			break
		}
		g.Go(func() error {
			if ctx.Err() != nil {
				return nil
			}
			if err := c.fetchDocument(path); err != nil {
				return xerrors.Errorf("%s: %w", path, err)
			}
			bar.Increment()
			return nil
		})
	}
	if err := g.Wait(); err != nil {
		return err
	}
	bar.Finish()
	return nil
}

// fetchDocument saves the document at path if it has Azure Linux 4.0
// products, and removes its file otherwise. A document that is not valid JSON
// is skipped and its file is kept, so that one broken document does not stop
// the update. It is fetched again when changes.csv lists it as changed.
func (c *Config) fetchDocument(path string) error {
	b, err := c.fetch(path)
	if err != nil {
		return err
	}

	ok, err := hasPlatformProducts(b)
	if err != nil {
		log.Printf("Skipping %s: %s", path, err)
		return nil
	}

	filePath := filepath.Join(c.baseDir, filepath.FromSlash(path))
	if !ok {
		if err = os.Remove(filePath); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return xerrors.Errorf("failed to remove %s: %w", filePath, err)
		}
		return nil
	}

	// utils.Write would escape "<" in the names of range products as
	// "\u003c", and the files would be hard to read, so the document is
	// indented as is.
	var buf bytes.Buffer
	if err = json.Indent(&buf, b, "", "  "); err != nil {
		return xerrors.Errorf("json indent error: %w", err)
	}
	if err = os.MkdirAll(filepath.Dir(filePath), os.ModePerm); err != nil {
		return xerrors.Errorf("failed to create %s: %w", filepath.Dir(filePath), err)
	}
	if err = os.WriteFile(filePath, buf.Bytes(), 0o644); err != nil {
		return xerrors.Errorf("file write error: %w", err)
	}
	return nil
}

func (c *Config) removeUnlisted(index map[string]bool) error {
	err := filepath.WalkDir(c.baseDir, func(path string, d fs.DirEntry, err error) error {
		if errors.Is(err, fs.ErrNotExist) && path == c.baseDir {
			return fs.SkipAll
		} else if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}

		rel, err := filepath.Rel(c.baseDir, path)
		if err != nil {
			return err
		}
		if index[filepath.ToSlash(rel)] {
			return nil
		}
		log.Printf("Removing %s", filepath.ToSlash(rel))
		return os.Remove(path)
	})
	if err != nil {
		return xerrors.Errorf("walk error: %w", err)
	}
	return nil
}

func (c *Config) fetch(path string) ([]byte, error) {
	u := c.baseURL.ResolveReference(&url.URL{Path: path})
	b, err := utils.FetchURL(u.String(), "", c.retry)
	if err != nil {
		return nil, xerrors.Errorf("failed to fetch %s: %w", u.String(), err)
	}
	return b, nil
}

// productTree holds the parts of product_tree that link packages to platforms.
type productTree struct {
	Branches      []branch       `json:"branches"`
	Relationships []relationship `json:"relationships"`
}

type relationship struct {
	RelatesToProductReference string `json:"relates_to_product_reference"`
}

type branch struct {
	Product *struct {
		ProductID string `json:"product_id"`
		Name      string `json:"name"`
	} `json:"product"`
	Branches []branch `json:"branches"`
}

// hasPlatformProducts reports whether the document relates a product to the
// Azure Linux 4.0 platform.
func hasPlatformProducts(b []byte) (bool, error) {
	var doc struct {
		ProductTree productTree `json:"product_tree"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return false, xerrors.Errorf("json decode error: %w", err)
	}

	platformIDs := make(map[string]bool)
	var walk func([]branch)
	walk = func(branches []branch) {
		for _, br := range branches {
			if br.Product != nil && br.Product.Name == platformName {
				platformIDs[br.Product.ProductID] = true
			}
			walk(br.Branches)
		}
	}
	walk(doc.ProductTree.Branches)

	return lo.ContainsBy(doc.ProductTree.Relationships, func(r relationship) bool {
		return platformIDs[r.RelatesToProductReference]
	}), nil
}
