package openeuler_test

import (
	"flag"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aquasecurity/vuln-list-update/openeuler"
)

var update = flag.Bool("update", false, "update golden files")

func TestConfig_Update(t *testing.T) {
	testCases := []struct {
		name             string
		appFs            afero.Fs
		xmlFileNames     map[string]string
		index            []string // served as index.txt instead of a file from xmlFileNames
		statusCodes      map[string]int
		goldenFiles      map[string]string
		expectedErrorMsg string
	}{
		{
			name:  "positive test openEuler",
			appFs: afero.NewMemMapFs(),
			xmlFileNames: map[string]string{
				"/security/data/cvrf/index.txt":                            "testdata/index.txt",
				"/security/data/cvrf/2021/cvrf-openEuler-SA-2021-1033.xml": "testdata/cvrf-openEuler-SA-2021-1033.xml",
				"/security/data/cvrf/2023/cvrf-openEuler-SA-2023-1374.xml": "testdata/cvrf-openEuler-SA-2023-1374.xml",
				"/security/data/cvrf/2024/cvrf-openEuler-SA-2024-1349.xml": "testdata/cvrf-openEuler-SA-2024-1349.xml",
				"/security/data/cvrf/2022/cvrf-openEuler-SA-2022-1693.xml": "testdata/cvrf-openEuler-SA-2022-1693.xml",
			},
			goldenFiles: map[string]string{
				"/tmp/openeuler/2021/openEuler-SA-2021-1033.json": "testdata/golden/openEuler-SA-2021-1033.json",
				"/tmp/openeuler/2023/openEuler-SA-2023-1374.json": "testdata/golden/openEuler-SA-2023-1374.json",
				"/tmp/openeuler/2024/openEuler-SA-2024-1349.json": "testdata/golden/openEuler-SA-2024-1349.json",
				"/tmp/openeuler/2022/openEuler-SA-2022-1693.json": "testdata/golden/openEuler-SA-2022-1693.json",
			},
		},
		{
			name:  "CVRF file listed in index.txt but missing on the server is skipped",
			appFs: afero.NewMemMapFs(),
			index: indexWithMissing(1),
			xmlFileNames: map[string]string{
				"/security/data/cvrf/2021/cvrf-openEuler-SA-2021-1033.xml": "testdata/cvrf-openEuler-SA-2021-1033.xml",
			},
			goldenFiles: map[string]string{
				"/tmp/openeuler/2021/openEuler-SA-2021-1033.json": "testdata/golden/openEuler-SA-2021-1033.json",
			},
		},
		{
			name:  "maximum number of CVRF files missing on the server is skipped",
			appFs: afero.NewMemMapFs(),
			index: indexWithMissing(20),
			xmlFileNames: map[string]string{
				"/security/data/cvrf/2021/cvrf-openEuler-SA-2021-1033.xml": "testdata/cvrf-openEuler-SA-2021-1033.xml",
			},
			goldenFiles: map[string]string{
				"/tmp/openeuler/2021/openEuler-SA-2021-1033.json": "testdata/golden/openEuler-SA-2021-1033.json",
			},
		},
		{
			name:  "too many CVRF files missing on the server",
			appFs: afero.NewMemMapFs(),
			index: indexWithMissing(21),
			xmlFileNames: map[string]string{
				"/security/data/cvrf/2021/cvrf-openEuler-SA-2021-1033.xml": "testdata/cvrf-openEuler-SA-2021-1033.xml",
			},
			goldenFiles:      map[string]string{},
			expectedErrorMsg: "failed to fetch CVRF data from repo.openeuler.org: failed to fetch URL: HTTP error. status code: 404",
		},
		{
			name:             "all CVRF files of a year missing on the server",
			appFs:            afero.NewMemMapFs(),
			index:            []string{"2021/cvrf-openEuler-SA-2021-9001.xml"},
			goldenFiles:      map[string]string{},
			expectedErrorMsg: "failed to fetch CVRF data from repo.openeuler.org: failed to fetch URL: HTTP error. status code: 404",
		},
		{
			name:  "server error is not skipped together with missing CVRF files",
			appFs: afero.NewMemMapFs(),
			index: indexWithMissing(2),
			xmlFileNames: map[string]string{
				"/security/data/cvrf/2021/cvrf-openEuler-SA-2021-1033.xml": "testdata/cvrf-openEuler-SA-2021-1033.xml",
			},
			statusCodes: map[string]int{
				"/security/data/cvrf/2021/cvrf-openEuler-SA-2021-9002.xml": http.StatusInternalServerError,
			},
			goldenFiles:      map[string]string{},
			expectedErrorMsg: "status code: 500",
		},
		{
			name:  "invalid filesystem write read only path",
			appFs: afero.NewReadOnlyFs(afero.NewOsFs()),
			xmlFileNames: map[string]string{
				"/security/data/cvrf/index.txt":                            "testdata/invalid-index.txt",
				"/security/data/cvrf/2021/cvrf-openEuler-SA-2021-1033.xml": "testdata/golden/openEuler-SA-2021-1033.json",
			},
			goldenFiles:      map[string]string{},
			expectedErrorMsg: "failed Update openEuler CVRF: failed to decode openEuler cvrf XML: EOF",
		},
		{
			name:  "empty file format",
			appFs: afero.NewMemMapFs(),
			xmlFileNames: map[string]string{
				"/security/data/cvrf/index.txt":                            "testdata/invalid-index.txt",
				"/security/data/cvrf/2021/cvrf-openEuler-SA-2021-1033.xml": "testdata/EOF.txt",
			},
			goldenFiles:      map[string]string{},
			expectedErrorMsg: "",
		},
		{
			name:  "invalid file format",
			appFs: afero.NewMemMapFs(),
			xmlFileNames: map[string]string{
				"/security/data/cvrf/index.txt":                            "testdata/invalid-index.txt",
				"/security/data/cvrf/2021/cvrf-openEuler-SA-2021-1033.xml": "testdata/invalid.txt",
			},
			goldenFiles:      map[string]string{},
			expectedErrorMsg: "failed Update openEuler CVRF: failed to decode openEuler cvrf XML: EOF",
		},
		{
			name:  "broken XML",
			appFs: afero.NewMemMapFs(),
			xmlFileNames: map[string]string{
				"/security/data/cvrf/index.txt":                            "testdata/invalid-index.txt",
				"/security/data/cvrf/2021/cvrf-openEuler-SA-2021-1033.xml": "testdata/broken-cvrf.xml",
			},
			goldenFiles:      map[string]string{},
			expectedErrorMsg: "failed Update openEuler CVRF: failed to decode openEuler cvrf XML: XML syntax error on line 180: unexpected EOF",
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Log("http ready to start...")
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if code, ok := tc.statusCodes[r.URL.Path]; ok {
					w.WriteHeader(code)
					return
				}
				if tc.index != nil && r.URL.Path == "/security/data/cvrf/index.txt" {
					_, err := w.Write([]byte(strings.Join(tc.index, "\n")))
					assert.NoError(t, err, tc.name)
					return
				}
				filePath, ok := tc.xmlFileNames[r.URL.Path]
				if !ok {
					http.NotFound(w, r)
					return
				}
				b, err := os.ReadFile(filePath)
				assert.NoError(t, err, tc.name)
				_, err = w.Write(b)
				assert.NoError(t, err, tc.name)
			}))
			t.Log("http started!")
			defer ts.Close()
			url := ts.URL + "/security/data/cvrf/"
			c := openeuler.Config{
				VulnListDir: "/tmp",
				URL:         url,
				AppFs:       tc.appFs,
				Retry:       0,
			}
			t.Log("updating...")
			err := c.Update()
			switch {
			case tc.expectedErrorMsg != "":
				require.Error(t, err)
				require.ErrorContains(t, err, tc.expectedErrorMsg)
				return
			default:
				assert.NoError(t, err, tc.name)
			}

			fileCount := 0
			err = afero.Walk(c.AppFs, "/", func(path string, info os.FileInfo, err error) error {
				if err != nil {
					return err
				}
				if info.IsDir() {
					return nil
				}
				fileCount += 1

				actual, err := afero.ReadFile(c.AppFs, path)
				require.NoError(t, err, tc.name)

				goldenPath, ok := tc.goldenFiles[path]
				assert.True(t, ok, tc.name)
				if *update {
					err = os.WriteFile(goldenPath, actual, 0666)
					assert.NoError(t, err, tc.name)
				}
				expected, err := os.ReadFile(goldenPath)
				assert.NoError(t, err, tc.name)

				assert.Equal(t, string(expected), string(actual), tc.name)

				return nil
			})
			assert.NoError(t, err, tc.name)
			assert.Equal(t, len(tc.goldenFiles), fileCount, tc.name)
		})
	}

}

// indexWithMissing returns index.txt lines for SA-2021-1033, which exists in testdata,
// followed by n advisories that the test server does not serve.
func indexWithMissing(n int) []string {
	lines := []string{"2021/cvrf-openEuler-SA-2021-1033.xml"}
	for i := 1; i <= n; i++ {
		lines = append(lines, fmt.Sprintf("2021/cvrf-openEuler-SA-2021-%d.xml", 9000+i))
	}
	return lines
}
