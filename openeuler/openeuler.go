package openeuler

import (
	"bufio"
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"path"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/cheggaaa/pb"
	"github.com/spf13/afero"
	"golang.org/x/xerrors"

	"github.com/aquasecurity/vuln-list-update/utils"
)

var (
	cvrfURL      = "https://repo.openeuler.org/security/data/cvrf"
	retry        = 5
	concurrency  = 20
	wait         = 1
	openeulerDir = "openeuler"

	// maxMissingCvrfs is how many CVRF files of one year may return 404 before the update fails.
	maxMissingCvrfs = 20
)

type Config struct {
	VulnListDir     string
	URL             string
	AppFs           afero.Fs
	Retry           int
	MaxMissingCvrfs int
}

func NewConfig() Config {
	return Config{
		VulnListDir:     utils.VulnListDir(),
		URL:             cvrfURL,
		AppFs:           afero.NewOsFs(),
		Retry:           retry,
		MaxMissingCvrfs: maxMissingCvrfs,
	}
}

func (c Config) Update() error {
	log.Print("Fetching openEuler CVRF data...")
	u, err := url.Parse(c.URL)
	if err != nil {
		return xerrors.Errorf("failed to parse openEuler URL: %w", err)
	}
	baseURL := u.Path
	u.Path = path.Join(baseURL, "index.txt")

	res, err := utils.FetchURL(u.String(), "", c.Retry)
	if err != nil {
		return xerrors.Errorf("Cannot download openEuler CVRF list: %v", err)
	}
	cvrfUrlsMap := make(map[string][]string)
	scanner := bufio.NewScanner(bytes.NewReader(res))
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			continue
		}
		// Take year from url
		// e.g. `2021/cvrf-openEuler-SA-2021-1001.xml` -> `2021`
		year, _, _ := strings.Cut(line, "/")
		u.Path = path.Join(baseURL, line)
		cvrfUrlsMap[year] = append(cvrfUrlsMap[year], u.String())
	}

	for year, urls := range cvrfUrlsMap {
		err = c.update(year, urls)
		if err != nil {
			return xerrors.Errorf("failed Update openEuler CVRF: %w", err)
		}
	}

	return nil
}

func (c Config) update(year string, urls []string) error {
	// The largest year holds ~1900 advisories; when repo.openeuler.org is slow
	// (throughput drops to ~1.6 advisories/sec) fetching it takes ~20 min, so a
	// 30 min timeout leaves headroom. A shorter limit reverts the whole run.
	cvrfXmls, err := utils.FetchConcurrently(urls, concurrency, wait, c.Retry, 30*time.Minute)
	if err != nil {
		if !onlyFewNotFound(err, len(urls), c.MaxMissingCvrfs) {
			return xerrors.Errorf("failed to fetch CVRF data from repo.openeuler.org: %w", err)
		}
		// index.txt sometimes lists advisories whose CVRF file was never published.
		// Skip them so that a few missing files do not block all other advisories.
		log.Printf("Skipping openEuler CVRF files listed in index.txt but missing on the server:\n%v", err)
	}

	var cvrfs []Cvrf
	for _, cvrfXml := range cvrfXmls {
		var cv Cvrf
		if len(cvrfXml) == 0 {
			log.Println("empty CVRF xml")
			continue
		}

		if !utf8.Valid(cvrfXml) {
			log.Println("invalid UTF-8")
			cvrfXml = []byte(strings.ToValidUTF8(string(cvrfXml), ""))
		}

		err = xml.Unmarshal(cvrfXml, &cv)
		if err != nil {
			return xerrors.Errorf("failed to decode openEuler cvrf XML: %w", err)
		}
		cvrfs = append(cvrfs, cv)
	}

	dir := filepath.Join(openeulerDir, year)
	log.Printf("Fetching openEuler CVRF %s data into %s ...", year, dir)

	bar := pb.StartNew(len(cvrfs))
	for _, cvrf := range cvrfs {
		yearDir := filepath.Join(c.VulnListDir, dir)
		if err = c.saveCvrf(yearDir, cvrf); err != nil {
			return xerrors.Errorf("failed to save CVRF: %w", err)
		}
		bar.Increment()
	}
	bar.Finish()

	return nil
}

// onlyFewNotFound reports whether err consists only of 404 responses,
// there are at most maxMissing of them, and at least one of total files was fetched.
// More missing files likely mean a broken server rather than a few unpublished advisories.
func onlyFewNotFound(err error, total, maxMissing int) bool {
	// FetchConcurrently joins per-URL errors with errors.Join.
	joined, ok := err.(interface{ Unwrap() []error })
	if !ok {
		// A single error (e.g. a timeout) is never a set of missing files.
		return false
	}
	errs := joined.Unwrap()
	if len(errs) > maxMissing || len(errs) >= total {
		return false
	}
	for _, e := range errs {
		var statusErr *utils.HTTPStatusError
		if !errors.As(e, &statusErr) || statusErr.StatusCode != http.StatusNotFound {
			return false
		}
	}
	return true
}

func (c Config) saveCvrf(dirName string, cvrf Cvrf) error {
	// e.g. openEuler-SA-2021-1033
	cvrfID := cvrf.Tracking.ID
	substrings := strings.Split(cvrfID, "-")
	if len(substrings) < 4 {
		log.Printf("invalid CVRF-ID format: %s", cvrfID)
		return nil
	}

	fileName := fmt.Sprintf("%s.json", cvrfID)
	if err := utils.WriteJSON(c.AppFs, dirName, fileName, cvrf); err != nil {
		return xerrors.Errorf("failed to write file: %w", err)
	}
	return nil
}
