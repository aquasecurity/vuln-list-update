package seal_test

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aquasecurity/vuln-list-update/osv"
	"github.com/aquasecurity/vuln-list-update/seal"
)

func Test_Update(t *testing.T) {
	tests := []struct {
		name      string
		path      string
		wantFiles []string
		wantErr   string
	}{
		{
			name: "happy path",
			wantFiles: []string{
				// renamed-name feed -> seal/renamed
				filepath.Join("renamed", "seal-screen", "CVE-2025-46803.json"),
				filepath.Join("renamed", "seal-glibc", "CVE-2023-6780.json"),
				filepath.Join("renamed", "seal-rsync", "CVE-2020-14387.json"),
				filepath.Join("renamed", "seal-requests", "CVE-2023-32681.json"),
				filepath.Join("renamed", "sealsecurity.io", "golang.org", "x", "crypto", "CVE-2025-22869.json"),
				filepath.Join("renamed", "seal-rack", "CVE-2025-61780.json"),
				filepath.Join("renamed", "seal.sp1.org.apache.logging.log4j", "log4j-core", "CVE-2025-68161.json"),
				filepath.Join("renamed", "@seal-security", "ajv", "CVE-2025-69873.json"),
				// no-prefix feed -> seal/noprefix
				filepath.Join("noprefix", "requests", "CVE-2023-32681.json"),
				filepath.Join("noprefix", "org.apache.logging.log4j", "log4j-core", "CVE-2025-68161.json"),
				filepath.Join("noprefix", "log4net", "CVE-2026-40021.json"),
				filepath.Join("noprefix", "phpseclib", "phpseclib", "CVE-2024-27354.json"),
				filepath.Join("noprefix", "jsonwebtoken", "CVE-2026-25537.json"),
			},
		},
		{
			name:    "sad path, unable to download archive",
			path:    "/unknown.zip",
			wantErr: "bad response code: 404",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/v1/osv/renamed/vulnerabilities.zip":
					http.ServeFile(w, r, filepath.Join("testdata", "vulnerabilities.zip"))
				case "/v1/osv/vulnerabilities.zip":
					http.ServeFile(w, r, filepath.Join("testdata", "vulnerabilities_original.zip"))
				default:
					http.NotFound(w, r)
				}
			}))
			defer ts.Close()

			// build test settings
			testDir := t.TempDir()
			ecosystems := map[string]osv.Ecosystem{
				"seal-renamed": {
					Dir: filepath.Join("seal", "renamed"),
					URL: ts.URL + "/v1/osv/renamed/vulnerabilities.zip",
				},
				"seal-noprefix": {
					Dir: filepath.Join("seal", "noprefix"),
					URL: ts.URL + "/v1/osv/vulnerabilities.zip",
				},
			}
			if tt.path != "" {
				ecosystems = map[string]osv.Ecosystem{
					"seal-renamed": {
						Dir: filepath.Join("seal", "renamed"),
						URL: ts.URL + tt.path,
					},
				}
			}

			c := seal.NewSeal(seal.WithDir(testDir), seal.WithEcosystems(ecosystems))

			err := c.Update()
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}
			assert.NoError(t, err)

			for _, wantFile := range tt.wantFiles {
				got, err := os.ReadFile(filepath.Join(testDir, "seal", wantFile))
				require.NoError(t, err)

				want, err := os.ReadFile(filepath.Join("testdata", "golden", wantFile))
				require.NoError(t, err)

				assert.JSONEq(t, string(want), string(got))
			}
		})
	}
}
