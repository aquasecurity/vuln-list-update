package csaf_test

import (
	"flag"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/samber/lo"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/tools/txtar"

	"github.com/aquasecurity/vuln-list-update/azure/csaf"
	"github.com/aquasecurity/vuln-list-update/utils"
)

var update = flag.Bool("update", false, "update golden files")

func TestConfig_Update(t *testing.T) {
	tests := []struct {
		name       string
		serverFile string // txtar with the files served by the test server
		// existingFile is a txtar with the files saved by an earlier run.
		// The files are put in the base dir and lastUpdated is set, unless
		// lastUpdated is zero.
		existingFile string
		lastUpdated  time.Time
		golden       string
		wantErr      string
	}{
		{
			name:       "first run",
			serverFile: "testdata/first_run.txtar",
			// Files left without lastUpdated, such as by an interrupted run,
			// are removed.
			existingFile: "testdata/existing.txtar",
			golden:       "testdata/golden/first_run",
		},
		{
			name:         "delta",
			serverFile:   "testdata/delta.txtar",
			existingFile: "testdata/existing.txtar",
			lastUpdated:  time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC),
			golden:       "testdata/golden/delta",
		},
		{
			// CVE-2026-0006 is listed in index.txt and changed after
			// lastUpdated, but the server does not have it.
			name:         "document cannot be fetched",
			serverFile:   "testdata/delta.txtar",
			existingFile: "testdata/existing.txtar",
			lastUpdated:  time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC),
			wantErr:      "msrc_cve-2026-0006.json: failed to fetch",
		},
		{
			name:         "empty index.txt",
			serverFile:   "testdata/empty_index.txtar",
			existingFile: "testdata/existing.txtar",
			lastUpdated:  time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC),
			wantErr:      "index.txt lists no documents",
		},
		{
			name:       "invalid path in index.txt",
			serverFile: "testdata/invalid_index.txtar",
			golden:     "testdata/golden/invalid_index",
		},
		{
			name:         "invalid document",
			serverFile:   "testdata/invalid_document.txtar",
			existingFile: "testdata/existing.txtar",
			lastUpdated:  time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC),
			golden:       "testdata/golden/invalid_document",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			serverFsys := parseTxtar(t, tt.serverFile)
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				http.ServeFileFS(w, r, serverFsys, strings.TrimPrefix(r.URL.Path, "/"))
			}))
			defer ts.Close()

			vulnListDir := t.TempDir()
			utils.SetVulnListDir(vulnListDir)
			baseDir := filepath.Join(vulnListDir, "azure-csaf-vex")

			if tt.existingFile != "" {
				require.NoError(t, os.CopyFS(baseDir, parseTxtar(t, tt.existingFile)))
			}
			if !tt.lastUpdated.IsZero() {
				require.NoError(t, utils.SetLastUpdatedDate("azure-csaf-vex", tt.lastUpdated))
			}

			c := csaf.NewConfig(
				csaf.WithBaseDir(baseDir),
				csaf.WithBaseURL(lo.Must(url.Parse(ts.URL))),
				csaf.WithRetry(0),
			)
			startedAt := time.Now().UTC()
			err := c.Update()
			if tt.wantErr != "" {
				assert.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)

			assertGoldenDir(t, tt.golden, readDir(t, baseDir))

			lastUpdated, err := utils.GetLastUpdatedDate("azure-csaf-vex")
			require.NoError(t, err)
			assert.False(t, lastUpdated.Before(startedAt), lastUpdated)
		})
	}
}

// readDir returns the contents of the files in dir, keyed by their paths
// relative to dir.
func readDir(t *testing.T, dir string) map[string]string {
	t.Helper()
	files := map[string]string{}
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		require.NoError(t, err)
		if d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(dir, path)
		require.NoError(t, err)
		b, err := os.ReadFile(path)
		require.NoError(t, err)
		files[filepath.ToSlash(rel)] = string(b)
		return nil
	})
	require.NoError(t, err)
	return files
}

func assertGoldenDir(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	if *update {
		require.NoError(t, os.RemoveAll(dir))
		for name, data := range files {
			p := filepath.Join(dir, filepath.FromSlash(name))
			require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o755))
			require.NoError(t, os.WriteFile(p, []byte(data), 0o644))
		}
	}
	assert.Equal(t, readDir(t, dir), files)
}

func parseTxtar(t *testing.T, path string) fs.FS {
	t.Helper()
	ar, err := txtar.ParseFile(path)
	require.NoError(t, err)
	fsys, err := txtar.FS(ar)
	require.NoError(t, err)
	return fsys
}
