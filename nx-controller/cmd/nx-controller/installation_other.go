//go:build !linux

package main

import "net/http"

// Installer distribution runs on Linux OpenWrt.
func withInstallerDownloads(next http.Handler, _ string) http.Handler { return next }
