package utils

import (
	"net/url"
	"testing"
)

// TestGHSA_pmg2_rph8_p8r6_JoinBasePathBackslashBypass demonstrates a path
// traversal vulnerability (GHSA-pmg2-rph8-p8r6) in JoinBasePath.
//
// JoinBasePath rejects paths containing forward-slash ".." sequences
// (e.g. "/../"), but does NOT check for backslash-based traversal.
// FixAndCleanPath later converts backslashes to forward slashes and calls
// path.Clean, which resolves ".." segments.  An attacker can supply a
// File-Path header like "/uploads%5c..%5c..%5csecret" which, after
// url.PathUnescape, becomes "/uploads\..\..\secret".  JoinBasePath's
// string checks see no forward-slash ".." patterns and let it through.
// FixAndCleanPath then normalises it to "/secret", escaping the user's
// BasePath restriction.
func TestGHSA_pmg2_rph8_p8r6_JoinBasePathBackslashBypass(t *testing.T) {
	// Simulate what FsStream/FsForm do:
	// 1. Read File-Path header (URL-encoded by the client)
	// 2. url.PathUnescape it
	// 3. Call JoinBasePath
	cases := []struct {
		name       string
		basePath   string
		headerVal  string // raw File-Path header value (percent-encoded)
		wantEscape bool   // true if the resolved path escapes basePath
		escaped    string // the resolved path that escapes
	}{
		{
			name:       "backslash traversal escapes basePath",
			basePath:   "/users/alice/data",
			headerVal:  "/uploads%5c..%5c..%5csecret%5cpasswd",
			wantEscape: true,
			escaped:    "/secret/passwd",
		},
		{
			name:       "backslash double-dot within subdir",
			basePath:   "/users/alice",
			headerVal:  "/safe%5c..%5c..%5c..%5cetc%5cshadow",
			wantEscape: true,
			escaped:    "/etc/shadow",
		},
		{
			name:       "encoded backslash with single dot-dot segment",
			basePath:   "/data",
			headerVal:  "/subdir%5c..%5cprivate%5ckey.pem",
			wantEscape: true,
			escaped:    "/private/key.pem",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Step 1: URL-unescape the header value (as FsStream does)
			unescaped, err := url.PathUnescape(tc.headerVal)
			if err != nil {
				t.Fatalf("PathUnescape failed: %v", err)
			}

			// Step 2: JoinBasePath should reject traversal but doesn't
			result, err := JoinBasePath(tc.basePath, unescaped)
			if err != nil {
				// If it rejects, the vuln is mitigated (test should fail
				// only in the vulnerable version where it does NOT reject).
				t.Skipf("JoinBasePath rejected input (vuln mitigated): %v", err)
			}

			// Step 3: Verify the result escapes the basePath
			if tc.wantEscape {
				if result == tc.escaped {
					t.Errorf("PATH TRAVERSAL: JoinBasePath(%q, unescape(%q)) = %q, "+
						"which is outside basePath %q\n"+
						"  Unescaped input: %q\n"+
						"  Expected rejection but got: %q",
						tc.basePath, tc.headerVal, result,
						tc.basePath, unescaped, result)
				} else if !IsSubPath(tc.basePath, result) {
					t.Errorf("PATH TRAVERSAL: resolved path %q is not under basePath %q",
						result, tc.basePath)
				}
			}
		})
	}
}

// TestGHSA_pmg2_rph8_p8r6_ParsePathDoubleDecodeTraversal demonstrates the
// double URL-decode vulnerability in the Down middleware's parsePath function.
//
// parsePath (server/middlewares/down.go) calls url.PathUnescape on the gin
// path parameter. When gin uses the default (decoded) Request.URL.Path for
// routing, a double-encoded request like /d/%252e%252e%252f... arrives at
// c.Param("path") as "/%2e%2e%2f...".  parsePath's PathUnescape then decodes
// it a second time to "/../...", and FixAndCleanPath resolves the ".."
// producing a traversed path.
//
// This test replicates parsePath's logic directly to show the issue.
func TestGHSA_pmg2_rph8_p8r6_ParsePathDoubleDecodeTraversal(t *testing.T) {
	// parsePath equivalent (from server/middlewares/down.go):
	parsePath := func(path string) string {
		path, _ = url.PathUnescape(path)
		return FixAndCleanPath(path)
	}

	cases := []struct {
		name string
		// ginParam simulates what c.Param("path") returns after gin's
		// routing has already decoded the first layer of percent-encoding.
		// A raw request URL of /d/%252e%252e%252fetc%252fpasswd results in
		// Go's HTTP server setting Request.URL.Path = /d/%2e%2e%2fetc%2fpasswd
		// and gin extracting param "path" = /%2e%2e%2fetc%2fpasswd.
		ginParam   string
		wantResult string
	}{
		{
			name:       "double-encoded traversal to /etc/passwd",
			ginParam:   "/%2e%2e%2f%2e%2e%2fetc%2fpasswd",
			wantResult: "/etc/passwd",
		},
		{
			name:       "double-encoded traversal to root",
			ginParam:   "/%2e%2e%2f%2e%2e%2f%2e%2e%2f",
			wantResult: "/",
		},
		{
			name:       "double-encoded single level up",
			ginParam:   "/public%2f%2e%2e%2fprivate%2fsecret.txt",
			wantResult: "/private/secret.txt",
		},
		{
			name:       "mix of decoded and encoded segments",
			ginParam:   "/storage/%2e%2e/admin/config.json",
			wantResult: "/admin/config.json",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			result := parsePath(tc.ginParam)
			if result == tc.wantResult {
				t.Errorf("PATH TRAVERSAL via double-decode: parsePath(%q) = %q\n"+
					"  The extra url.PathUnescape in parsePath decodes %%2e to '.' and %%2f to '/',\n"+
					"  then path.Clean resolves '..' producing a traversed path.\n"+
					"  An attacker sends a double-encoded URL (e.g. /d/%%252e%%252e%%252f...)\n"+
					"  to reach arbitrary virtual filesystem paths.",
					tc.ginParam, result)
			}
		})
	}
}

// TestGHSA_pmg2_rph8_p8r6_FsUpMiddlewareBackslashBypass demonstrates the
// path traversal in the FsUp middleware (server/middlewares/fsup.go).
//
// FsUp reads the File-Path header, URL-unescapes it, then calls
// user.JoinPath → JoinBasePath.  The same backslash bypass applies:
// stdpath.Dir(path) is called on the traversed path, producing a directory
// outside the user's permitted area for the meta/permission lookup.
func TestGHSA_pmg2_rph8_p8r6_FsUpMiddlewareBackslashBypass(t *testing.T) {
	// Simulate what FsUp does with the path after JoinPath:
	// It calls stdpath.Dir(path) for the permission check.
	// If path has been traversed, Dir also points outside bounds.

	headerVal := "/safe%5c..%5c..%5cadmin%5cconfig.json"
	unescaped, err := url.PathUnescape(headerVal)
	if err != nil {
		t.Fatalf("PathUnescape failed: %v", err)
	}

	// JoinBasePath should reject this but doesn't (backslash bypass)
	basePath := "/users/bob"
	result, err := JoinBasePath(basePath, unescaped)
	if err != nil {
		t.Skipf("JoinBasePath rejected (vuln mitigated): %v", err)
	}

	// The resolved path escapes basePath
	if !IsSubPath(basePath, result) {
		t.Errorf("PATH TRAVERSAL in FsUp flow: header %q → unescape → %q → JoinBasePath → %q\n"+
			"  Resolved path is outside basePath %q.\n"+
			"  The FsUp middleware would then check permissions for stdpath.Dir(%q) = wrong directory.",
			headerVal, unescaped, result, basePath, result)
	}
}
