# vuln-list-update

[![Go Report Card][report-card-img]][report-card]
[![License][license-img]][license]
[![Update vuln-list repo](https://github.com/aquasecurity/vuln-list-update/actions/workflows/update.yml/badge.svg)](https://github.com/aquasecurity/vuln-list-update/actions/workflows/update.yml)

[report-card-img]: https://goreportcard.com/badge/github.com/aquasecurity/vuln-list-update
[report-card]: https://goreportcard.com/report/github.com/aquasecurity/vuln-list-update
[license-img]: https://img.shields.io/badge/License-Apache%202.0-blue.svg
[license]: https://github.com/aquasecurity/vuln-list-update/blob/main/LICENSE

Collect vulnerability information and save it in parsable format automatically

## Data
- https://github.com/aquasecurity/vuln-list/
- https://github.com/aquasecurity/vuln-list-debian/ (Debian)
- https://github.com/aquasecurity/vuln-list-nvd/ (NVD)
- https://github.com/aquasecurity/vuln-list-redhat/ (Red Hat)
- https://github.com/aquasecurity/vuln-list-suse/ (SUSE CVRF and CSAF)

## Usage

```
$ vuln-list-update -h
Usage of vuln-list-update:
  -target string
        update target (nvd, alpine, alpine-unfixed, redhat, redhat-oval, debian, ubuntu, amazon, bottlerocket, oracle-oval, suse-cvrf, suse-csaf, photon, arch-linux, ghsa, glad, cwe, osv, mariner, kevc, wolfi, chainguard, azure, azure-csaf-vex, openeuler, echo, echo-osv, minimos, rootio, seal)
  -target-branch string
    	alternative repository branch (only glad)
  -target-uri string
    	alternative repository URI (only glad)
  -years string
    	update years (only redhat)
```

## Author
Teppei Fukuda (knqyf263)
