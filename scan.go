package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

var lastReport Report

// scanReport runs a read-only scan without printing anything, for the MCP
// server and for callers that only want the Report.
func scanReport(ctx context.Context, c Config) (Report, int) {
	c.ScanOnly, c.Quiet = true, true
	code := run(ctx, c)
	return lastReport, code
}

// scanImage runs this same static binary inside a container image, as
// root inside a throwaway container, so the image's own package manager
// answers. EXPERIMENTAL: needs docker or podman on this machine, network
// access from the container, and an image with a package manager
// (distroless and scratch images are reported as "no package manager").
func scanImage(ctx context.Context, image string, asJSON bool) int {
	engine := ""
	for _, e := range []string{"docker", "podman"} {
		if have(e) {
			engine = e
			break
		}
	}
	if engine == "" {
		logf("scan image needs docker or podman")
		return 1
	}
	if strings.HasPrefix(image, "-") || strings.ContainsAny(image, " \t\n;|&`$") {
		logf("invalid image name %q", image)
		return 1
	}
	exe, err := os.Executable()
	if err != nil {
		logf("%v", err)
		return 1
	}
	args := imageScanArgs(engine, exe, image)
	logf("running: %s %s", engine, strings.Join(args, " "))
	cmd := exec.CommandContext(ctx, engine, args...)
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	var r Report
	if jerr := json.Unmarshal(out, &r); jerr != nil {
		logf("scan inside %s failed: %v", image, err)
		return 1
	}
	r.Host = image
	if asJSON {
		b, _ := json.MarshalIndent(r, "", "  ")
		fmt.Println(string(b))
	} else {
		fmt.Printf("Image:   %s (%s, %s)\nGrade:   %s · %d, %d exploited open\n\n", image, r.OS, r.PackageManager, r.Grade, r.Score, r.Exploited)
		for n, i := range r.Items {
			fmt.Printf(" %d. %s\n", n+1, i)
		}
		if len(r.Items) == 0 {
			fmt.Println("Nothing needs attention in this image.")
		}
	}
	if len(r.Items) > 0 {
		return 2
	}
	return 0
}

func imageScanArgs(engine, exe, image string) []string {
	return []string{"run", "--rm", "--pull=missing", "--user", "0", "--entrypoint", "/hekim-scan",
		"-v", exe + ":/hekim-scan:ro", "--security-opt", "no-new-privileges",
		image, "-c", "/dev/null", "scan", "--refresh", "--json"}
}
