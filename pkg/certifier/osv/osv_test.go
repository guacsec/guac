//
// Copyright 2022 The GUAC Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package osv

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"

	osv_models "github.com/google/osv-scanner/pkg/models"
	osv_scanner "github.com/google/osv-scanner/pkg/osv"
	"github.com/guacsec/guac/pkg/assembler/clients/generated"
	attestation_vuln "github.com/guacsec/guac/pkg/certifier/attestation/vuln"
	"github.com/guacsec/guac/pkg/certifier/components/root_package"
	attestationv1 "github.com/in-toto/attestation/go/v1"

	"github.com/guacsec/guac/internal/testing/dochelper"
	"github.com/guacsec/guac/internal/testing/testdata"
	"github.com/guacsec/guac/pkg/handler/processor"
	"github.com/guacsec/guac/pkg/logging"
	"github.com/guacsec/guac/pkg/metrics"
)

func TestOSVCertifier_CertifyVulns(t *testing.T) {
	ctx := logging.WithLogger(context.Background())

	tests := []struct {
		name          string
		rootComponent interface{}
		want          []*processor.Document
		wantErr       bool
		errMessage    error
	}{{
		name:          "query and generate attestation for OSV",
		rootComponent: []*root_package.PackageNode{&testdata.Text4ShellPackage, &testdata.SecondLevelPackage, &testdata.Log4JPackage, &testdata.RootPackage},
		want: []*processor.Document{
			{
				Blob:   []byte(testdata.Text4ShellVulAttestationV02),
				Type:   processor.DocumentITE6Vul,
				Format: processor.FormatJSON,
				SourceInformation: processor.SourceInformation{
					Collector: INVOC_URI,
					Source:    INVOC_URI,
				},
			},
			{
				Blob:   []byte(testdata.SecondLevelVulAttestationV02),
				Type:   processor.DocumentITE6Vul,
				Format: processor.FormatJSON,
				SourceInformation: processor.SourceInformation{
					Collector: INVOC_URI,
					Source:    INVOC_URI,
				},
			},
			{
				Blob:   []byte(testdata.Log4JVulAttestationV02),
				Type:   processor.DocumentITE6Vul,
				Format: processor.FormatJSON,
				SourceInformation: processor.SourceInformation{
					Collector: INVOC_URI,
					Source:    INVOC_URI,
				},
			},
			{
				Blob:   []byte(testdata.RootVulAttestationV02),
				Type:   processor.DocumentITE6Vul,
				Format: processor.FormatJSON,
				SourceInformation: processor.SourceInformation{
					Collector: INVOC_URI,
					Source:    INVOC_URI,
				},
			},
		},
		wantErr: false,
	}, {
		name:          "bad type",
		rootComponent: map[string]string{},
		wantErr:       true,
		errMessage:    ErrOSVComponenetTypeMismatch,
	}, {
		name:          "ensure intermediate vulnerabilities are reported",
		rootComponent: []*root_package.PackageNode{&testdata.VertxWebCommonPackage, &testdata.VertxAuthCommonPackage, &testdata.VertxBridgeCommonPackage, &testdata.VertxCoreCommonPackage, &testdata.VertxWebPackage},
		want: []*processor.Document{
			{
				Blob:   []byte(testdata.VertxWebCommonAttestationV02),
				Type:   processor.DocumentITE6Vul,
				Format: processor.FormatJSON,
				SourceInformation: processor.SourceInformation{
					Collector: INVOC_URI,
					Source:    INVOC_URI,
				},
			},
			{
				Blob:   []byte(testdata.VertxAuthCommonAttestationV02),
				Type:   processor.DocumentITE6Vul,
				Format: processor.FormatJSON,
				SourceInformation: processor.SourceInformation{
					Collector: INVOC_URI,
					Source:    INVOC_URI,
				},
			},
			{
				Blob:   []byte(testdata.VertxBridgeCommonAttestationV02),
				Type:   processor.DocumentITE6Vul,
				Format: processor.FormatJSON,
				SourceInformation: processor.SourceInformation{
					Collector: INVOC_URI,
					Source:    INVOC_URI,
				},
			},
			{
				Blob:   []byte(testdata.VertxCoreCommonAttestationV02),
				Type:   processor.DocumentITE6Vul,
				Format: processor.FormatJSON,
				SourceInformation: processor.SourceInformation{
					Collector: INVOC_URI,
					Source:    INVOC_URI,
				},
			},
			{
				Blob:   []byte(testdata.VertxWebAttestationV02),
				Type:   processor.DocumentITE6Vul,
				Format: processor.FormatJSON,
				SourceInformation: processor.SourceInformation{
					Collector: INVOC_URI,
					Source:    INVOC_URI,
				},
			},
		},
		wantErr: false,
	}}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			o := NewOSVCertificationParser()
			collectedDocs := []*processor.Document{}
			docChan := make(chan *processor.Document, 1)
			errChan := make(chan error, 1)
			defer close(docChan)
			defer close(errChan)
			go func() {
				errChan <- o.CertifyComponent(ctx, tt.rootComponent, docChan)
			}()
			numCollectors := 1
			certifiersDone := 0
			var err error
			for certifiersDone < numCollectors {
				select {
				case d := <-docChan:
					collectedDocs = append(collectedDocs, d)
				case err = <-errChan:
					if (err != nil) != tt.wantErr {
						t.Errorf("g.RetrieveArtifacts() error = %v, wantErr %v", err, tt.wantErr)
						return
					}
					if err != nil {
						if !errors.Is(err, tt.errMessage) {
							t.Errorf("Certify() errored with message = %v, wanted error message %v", err, tt.errMessage)
						}
						return
					}
					certifiersDone += 1

				}
			}
			// Drain anything left in document channel
			for len(docChan) > 0 {
				d := <-docChan
				collectedDocs = append(collectedDocs, d)
			}
			if err == nil {
				sort.Slice(collectedDocs, func(i, j int) bool {
					uriI, errI := dochelper.ExtractURI(collectedDocs[i].Blob)
					uriJ, errJ := dochelper.ExtractURI(collectedDocs[j].Blob)
					if errI != nil || errJ != nil {
						return false
					}
					return uriI < uriJ
				})
				sort.Slice(tt.want, func(i, j int) bool {
					uriI, errI := dochelper.ExtractURI(tt.want[i].Blob)
					uriJ, errJ := dochelper.ExtractURI(tt.want[j].Blob)
					if errI != nil || errJ != nil {
						return false
					}
					return uriI < uriJ
				})
				if len(collectedDocs) != len(tt.want) {
					t.Errorf("collected docs does not match wanted")
				}
				for i := range collectedDocs {
					result, err := dochelper.DocEqualWithTimestamp(collectedDocs[i], tt.want[i])
					if err != nil {
						t.Error(err)
					}
					if !result {
						t.Errorf("g.RetrieveArtifacts() = %v, want %v", string(collectedDocs[i].Blob), string(tt.want[i].Blob))
					}
				}
			}
		})
	}
}

func Test_createAttestation(t *testing.T) {
	currentTime := time.Now()
	type args struct {
		purl  string
		vulns []osv_models.Vulnerability
	}
	tests := []struct {
		name string
		args args
		want *attestation_vuln.VulnerabilityStatement
	}{
		{
			name: "default",
			args: args{
				purl: "",
				vulns: []osv_models.Vulnerability{
					{
						ID: "testId",
					},
				},
			},
			want: &attestation_vuln.VulnerabilityStatement{
				Statement: attestationv1.Statement{
					Type:          attestationv1.StatementTypeUri,
					PredicateType: attestation_vuln.PredicateVulnV2,
					Subject:       []*attestationv1.ResourceDescriptor{{Name: ""}},
				},
				Predicate: attestation_vuln.VulnerabilityPredicate{
					Scanner: attestation_vuln.Scanner{
						Uri:     URI,
						Version: VERSION,
						Result:  []attestation_vuln.Result{{Id: "testId"}},
					},
					Metadata: attestation_vuln.Metadata{
						ScanStartedOn: &currentTime,
					},
				},
			},
		},
		{
			name: "with severity and score",
			args: args{
				purl: "",
				vulns: []osv_models.Vulnerability{
					{
						ID: "CVE-2024-3094",
						Severity: []osv_models.Severity{
							{
								Type:  osv_models.SeverityCVSSV3,
								Score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
							},
						},
					},
				},
			},
			want: &attestation_vuln.VulnerabilityStatement{
				Statement: attestationv1.Statement{
					Type:          attestationv1.StatementTypeUri,
					PredicateType: attestation_vuln.PredicateVulnV2,
					Subject:       []*attestationv1.ResourceDescriptor{{Name: ""}},
				},
				Predicate: attestation_vuln.VulnerabilityPredicate{
					Scanner: attestation_vuln.Scanner{
						Uri:     URI,
						Version: VERSION,
						Result: []attestation_vuln.Result{
							{
								Id: "CVE-2024-3094",
								Severity: []attestation_vuln.Severity{
									{
										Method: string(generated.VulnerabilityScoreTypeCvssv3),
										Score:  "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
									},
								},
							},
						},
					},
					Metadata: attestation_vuln.Metadata{
						ScanStartedOn: &currentTime,
					},
				},
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			currentTime := time.Now()
			got := createAttestation(test.args.purl, test.args.vulns, currentTime)
			if !deepEqualIgnoreTimestamp(got, test.want) {
				t.Errorf("createAttestation() = %v, want %v", got, test.want)
			}
		})
	}
}

func deepEqualIgnoreTimestamp(a, b *attestation_vuln.VulnerabilityStatement) bool {
	// create a copy of a and b, and set the ScannedOn field to nil because the timestamps will be different
	aCopy := a
	bCopy := b
	aCopy.Predicate.Metadata.ScanStartedOn = nil
	bCopy.Predicate.Metadata.ScanStartedOn = nil
	aCopy.Predicate.Metadata.ScanFinishedOn = nil
	bCopy.Predicate.Metadata.ScanFinishedOn = nil

	// use DeepEqual to compare the copies
	return reflect.DeepEqual(aCopy, bCopy)
}

func TestOSVCertifierRateLimiter(t *testing.T) {
	// Set up the logger
	var logBuffer bytes.Buffer
	encoderConfig := zap.NewProductionEncoderConfig()
	core := zapcore.NewCore(
		zapcore.NewJSONEncoder(encoderConfig),
		zapcore.AddSync(&logBuffer),
		zap.DebugLevel,
	)
	logger := zap.New(core).Sugar()

	ctx := context.Background()
	ctx = context.WithValue(ctx, logging.ChildLoggerKey, logger)

	// Set up a mock OSV server
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		response := osv_scanner.BatchedResponse{
			Results: []osv_scanner.MinimalResponse{
				{
					Vulns: []osv_scanner.MinimalVulnerability{
						{
							ID: "TestID",
						},
					},
				},
			},
		}
		err := json.NewEncoder(w).Encode(response)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
	}))
	defer server.Close()

	oldRateLimit := rateLimit
	rateLimit = 5
	oldRateLimitInterval := rateLimitInterval
	rateLimitInterval = time.Second
	defer func() {
		rateLimit = oldRateLimit
		rateLimitInterval = oldRateLimitInterval
	}()

	cert := NewOSVCertificationParser()

	// Make requests to the mock server
	for i := 0; i < rateLimit+1; i++ {
		req, err := http.NewRequestWithContext(ctx, "POST", server.URL, nil)
		assert.NoError(t, err)

		resp, err := cert.(*osvCertifier).osvHTTPClient.Do(req)
		assert.NoError(t, err)
		_ = resp.Body.Close()
	}

	// Check if the log contains any rate limiting messages
	logOutput := logBuffer.String()

	assert.Contains(t, logOutput, "Rate limit exceeded")
}

// erroringTransport always fails the request, simulating an OSV query
// failure without depending on the network.
type erroringTransport struct{}

func (erroringTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("boom")
}

func TestOSVCertifier_RecordsErrorMetric(t *testing.T) {
	ctx := logging.WithLogger(context.Background())
	ctx = metrics.WithMetrics(ctx, "osv_test")
	collector := metrics.FromContext(ctx, "osv_test")

	counter, err := collector.RegisterCounter(ctx, OSVQueryErrorsCounter)
	assert.NoError(t, err)

	cert := &osvCertifier{
		osvHTTPClient: &http.Client{Transport: erroringTransport{}},
		Metrics:       collector,
	}

	docChan := make(chan *processor.Document, 1)
	err = cert.CertifyComponent(ctx, []*root_package.PackageNode{&testdata.Log4JPackage}, docChan)
	assert.Error(t, err)

	counterVec, ok := counter.(prometheus.Collector)
	assert.True(t, ok, "counter should implement prometheus.Collector")
	assert.NoError(t, testutil.CollectAndCompare(counterVec, strings.NewReader(`
		# HELP guac_osv_test_osv_query_errors Counter for osv_test_osv_query_errors
		# TYPE guac_osv_test_osv_query_errors counter
		guac_osv_test_osv_query_errors 1
	`)))
}

func TestFilterVulnsAffectingPurl(t *testing.T) {
	const purl = "pkg:apk/alpine/busybox@1.36.1-r19?arch=x86_64&distro=alpine-3.19"
	affected := osv_models.Affected{Versions: []string{"1.36.1-r18"}}
	affected.Package.Name = "busybox"
	affected.Package.Ecosystem = "Alpine:v3.19"
	fixed := osv_models.Vulnerability{ID: "CVE-2023-42363", Affected: []osv_models.Affected{affected}}
	affected.Package.Purl = "pkg:apk/alpine/busybox?arch=source"
	affected.Versions = []string{"1.36.1-r19"}
	current := osv_models.Vulnerability{ID: "affected", Affected: []osv_models.Affected{affected}}
	affected.Package.Ecosystem = "Alpine:v3.18"
	other := osv_models.Vulnerability{ID: "other-release", Affected: []osv_models.Affected{affected}}
	assert.Equal(t, []osv_models.Vulnerability{current}, filterVulnsAffectingPurl(purl, []osv_models.Vulnerability{fixed, current, other}))
}

func TestFilterVulnsAffectingPurlNameFallback(t *testing.T) {
	tests := []struct {
		name   string
		purl   string
		osvPkg string
		want   bool
	}{
		{name: "scoped npm", purl: "pkg:npm/%40review/example@1.2.3", osvPkg: "@review/example", want: true},
		{name: "scoped npm other scope", purl: "pkg:npm/%40review/example@1.2.3", osvPkg: "@other/example", want: false},
		{name: "scoped npm basename only", purl: "pkg:npm/%40review/example@1.2.3", osvPkg: "example", want: false},
		{name: "unscoped npm", purl: "pkg:npm/lodash@1.2.3", osvPkg: "lodash", want: true},
		{name: "go module", purl: "pkg:golang/example.com/review/module@1.2.3", osvPkg: "example.com/review/module", want: true},
		{name: "go module other path", purl: "pkg:golang/example.com/review/module@1.2.3", osvPkg: "example.com/other/module", want: false},
		{name: "go module basename only", purl: "pkg:golang/example.com/review/module@1.2.3", osvPkg: "module", want: false},
		{name: "maven", purl: "pkg:maven/org.example/lib@1.2.3", osvPkg: "org.example:lib", want: true},
		{name: "maven other group", purl: "pkg:maven/org.example/lib@1.2.3", osvPkg: "org.other:lib", want: false},
		{name: "debian", purl: "pkg:deb/debian/curl@1.2.3", osvPkg: "curl", want: true},
		{name: "alpine", purl: "pkg:apk/alpine/busybox@1.2.3", osvPkg: "busybox", want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			affected := osv_models.Affected{Versions: []string{"1.2.3"}}
			affected.Package.Name = tt.osvPkg
			vuln := osv_models.Vulnerability{ID: "GHSA-test", Affected: []osv_models.Affected{affected}}
			got := filterVulnsAffectingPurl(tt.purl, []osv_models.Vulnerability{vuln})
			if tt.want {
				assert.Equal(t, []osv_models.Vulnerability{vuln}, got)
			} else {
				assert.Empty(t, got)
			}
		})
	}
}
