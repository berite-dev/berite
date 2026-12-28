package main

import (
	"os"
	"regexp"
	"slices"
	"testing"
)

// The Helm chart sets every BERITE_*_IMAGE the worker reads, and no other: a scanner missing from the chart's
// berite.scanners list would run its compose default image, which the cluster's admission policy denies.
func TestChartScannerImages(t *testing.T) {
	tpl, err := os.ReadFile("../../deploy/helm/berite/templates/_helpers.tpl")
	if err != nil {
		t.Fatal(err)
	}
	block := regexp.MustCompile(`(?s)define "berite\.scanners".*?\{\{- define`).Find(tpl)
	var chart []string
	for _, m := range regexp.MustCompile(`: (BERITE_[A-Z_]+_IMAGE)\n`).FindAllSubmatch(block, -1) {
		chart = append(chart, string(m[1]))
		t.Setenv(string(m[1]), string(m[1]))
	}
	var read []string
	worker := images()
	delete(worker, "fetch") // shortcut: no registry scans on Kubernetes yet, drop this line when the chart gets them
	for name, v := range worker {
		if v == "" {
			t.Errorf("%s: the worker reads its image setting, but the chart doesn't set it", name)
		}
		read = append(read, v)
	}
	slices.Sort(chart)
	slices.Sort(read)
	if read = slices.Compact(read); len(chart) == 0 || !slices.Equal(chart, read) {
		t.Errorf("the chart sets %q, the worker reads %q", chart, read)
	}
}
