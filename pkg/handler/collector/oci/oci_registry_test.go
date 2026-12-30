//
// Copyright 2024 The GUAC Authors.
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

package oci

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"

	mockregistry "github.com/guacsec/guac/internal/testing/mockRegistry"
	"github.com/guacsec/guac/pkg/collectsub/datasource"
	"github.com/guacsec/guac/pkg/collectsub/datasource/inmemsource"
	"github.com/guacsec/guac/pkg/handler/collector"
	"github.com/guacsec/guac/pkg/handler/processor"
	"github.com/guacsec/guac/pkg/handler/processor/guesser"
	"github.com/guacsec/guac/pkg/metrics"
	"github.com/opencontainers/go-digest"
	"github.com/pkg/errors"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/regclient/regclient"
	"github.com/regclient/regclient/config"
	"github.com/regclient/regclient/types/descriptor"
	"github.com/regclient/regclient/types/mediatype"
	v1 "github.com/regclient/regclient/types/oci/v1"
	"github.com/regclient/regclient/types/platform"
)

func TestOCIRegistryCollectionPipeline(t *testing.T) {
	ctx := context.Background()

	// Create mock registry content
	imageLayerBytes := []byte("mock image layer content")
	imageLayerDigest := digest.FromBytes(imageLayerBytes)

	sbomBlobBytes := []byte("mock SBOM content")
	sbomBlobDigest := digest.FromBytes(sbomBlobBytes)

	// Create image manifest
	imageManifest := v1.Manifest{
		Versioned: v1.ManifestSchemaVersion,
		Config: descriptor.Descriptor{
			MediaType: "application/vnd.oci.image.config.v1+json",
			Digest:    digest.FromString("mock image config"),
			Size:      1,
		},
		Layers: []descriptor.Descriptor{
			{
				MediaType: "application/vnd.oci.image.layer.v1.tar+gzip",
				Digest:    imageLayerDigest,
				Size:      int64(len(imageLayerBytes)),
			},
		},
	}
	imageBytes, err := json.Marshal(imageManifest)
	if err != nil {
		t.Fatalf("Failed to marshal image manifest: %v", err)
	}
	imageDigest := digest.FromBytes(imageBytes)

	// Create SBOM manifest
	sbomManifest := v1.Manifest{
		Versioned: v1.ManifestSchemaVersion,
		Config: descriptor.Descriptor{
			MediaType: "application/vnd.example.sbom.config.v1+json",
			Digest:    digest.FromString("mock sbom config"),
			Size:      1,
		},
		ArtifactType: SpdxJson,
		Layers: []descriptor.Descriptor{
			{
				MediaType: "application/vnd.example.sbom.layer.v1+json",
				Digest:    sbomBlobDigest,
				Size:      int64(len(sbomBlobBytes)),
			},
		},
		Annotations: map[string]string{
			"org.opencontainers.image.ref.name": "latest.sbom",
		},
		Subject: &descriptor.Descriptor{
			MediaType: "application/vnd.oci.image.manifest.v1+json",
			Digest:    imageDigest,
			Size:      int64(len(imageBytes)),
		},
	}
	sbomBytes, err := json.Marshal(sbomManifest)
	if err != nil {
		t.Fatalf("Failed to marshal sbom manifest: %v", err)
	}
	sbomDigest := digest.FromBytes(sbomBytes)

	// Initialize mock registry content
	content := &mockregistry.RegistryContent{
		Repositories: map[string]*mockregistry.RepositoryContent{
			"ubuntu": {
				Tags: map[string]string{
					"latest":      imageDigest.String(),
					"latest.sbom": sbomDigest.String(),
				},
				Manifests: map[string]mockregistry.ManifestContent{
					imageDigest.String(): {
						Content:   imageBytes,
						MediaType: "application/vnd.oci.image.manifest.v1+json",
						Digest:    imageDigest,
						Referrers: []descriptor.Descriptor{
							{
								MediaType:    "application/vnd.oci.image.manifest.v1+json",
								Digest:       sbomDigest,
								Size:         int64(len(sbomBytes)),
								ArtifactType: SpdxJson,
								Annotations: map[string]string{
									"org.opencontainers.image.ref.name": "sbom",
								},
							},
						},
					},
					sbomDigest.String(): {
						Content:      sbomBytes,
						MediaType:    "application/vnd.oci.image.manifest.v1+json",
						Digest:       sbomDigest,
						ArtifactType: SpdxJson,
					},
				},
				Blobs: map[string][]byte{
					imageLayerDigest.String(): imageLayerBytes,
					sbomBlobDigest.String():   sbomBlobBytes,
				},
			},
		},
	}

	// Create mock registry
	registry := mockregistry.NewMockRegistry(content)
	defer registry.Close()

	// Extract host from registry URL
	parsedURL, err := url.Parse(registry.URL())
	if err != nil {
		t.Fatalf("Failed to parse mock registry URL: %v", err)
	}
	registryHost := parsedURL.Host

	// Create collect data source
	ds := toRegistryDataSource(t, []string{registryHost})

	// Configure registry client options
	rcOpts := getRegClientOptions()
	rcOpts = append(rcOpts,
		regclient.WithConfigHost([]config.Host{{
			Name:     registryHost,
			Hostname: registryHost,
			TLS:      config.TLSDisabled,
		}}...),
	)

	// Create and register collector
	g := NewOCIRegistryCollector(ctx, ds, false, 0, rcOpts...)

	collector.DeregisterDocumentCollector(OCIRegistryCollector)
	if err := collector.RegisterDocumentCollector(g, OCIRegistryCollector); err != nil &&
		!errors.Is(err, collector.ErrCollectorOverwrite) {
		t.Fatalf("could not register collector: %v", err)
	}
	// The collector registry is global, so later tests in this package would
	// otherwise also run this collector against the closed mock registry.
	t.Cleanup(func() { collector.DeregisterDocumentCollector(OCIRegistryCollector) })

	// Run collection with timeout
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	var collectedDocs []*processor.Document
	em := func(d *processor.Document) error {
		collectedDocs = append(collectedDocs, d)
		return nil
	}
	eh := func(err error) bool {
		if err != nil {
			t.Fatalf("Collector error handler error: %v", err)
		}
		return true
	}

	if err := collector.Collect(ctx, em, eh); err != nil {
		t.Fatalf("Collector error: %v", err)
	}

	// Validate results
	if len(collectedDocs) != 1 {
		t.Fatalf("Expected 1 collected document, got %d", len(collectedDocs))
	}

	doc := collectedDocs[0]

	// Validate document properties
	if doc.Type != processor.DocumentSPDX {
		t.Errorf("doc.Type = %v, want %v", doc.Type, processor.DocumentSPDX)
	}
	if doc.Format != processor.FormatJSON {
		t.Errorf("doc.Format = %v, want %v", doc.Format, processor.FormatJSON)
	}
	if doc.Encoding != "" {
		t.Errorf("doc.Encoding = %v, want empty string", doc.Encoding)
	}
	if doc.SourceInformation.Collector != OCICollector {
		t.Errorf("doc.SourceInformation.Collector = %v, want %v", doc.SourceInformation.Collector, OCICollector)
	}

	expectedSource := fmt.Sprintf("%s/ubuntu@%s", registryHost, sbomDigest)
	if doc.SourceInformation.Source != expectedSource {
		t.Errorf("doc.SourceInformation.Source = %v, want %v", doc.SourceInformation.Source, expectedSource)
	}

	expectedDocRef := strings.ReplaceAll(sbomBlobDigest.String(), ":", "_")
	if doc.SourceInformation.DocumentRef != expectedDocRef {
		t.Errorf("doc.SourceInformation.DocumentRef = %v, want %v", doc.SourceInformation.DocumentRef, expectedDocRef)
	}
}

func toRegistryDataSource(t *testing.T, ociRegistryValues []string) datasource.CollectSource {
	values := []datasource.Source{}
	for _, v := range ociRegistryValues {
		values = append(values, datasource.Source{Value: v})
	}

	ds, err := inmemsource.NewInmemDataSources(&datasource.DataSources{
		OciRegistryDataSources: values,
	})
	if err != nil {
		panic(err)
	}
	return ds
}

func TestOCIRegistryCollector_RecordsArtifactErrorMetric(t *testing.T) {
	registry := mockregistry.NewMockRegistry(&mockregistry.RegistryContent{
		Repositories: map[string]*mockregistry.RepositoryContent{},
	})
	defer registry.Close()

	parsedURL, err := url.Parse(registry.URL())
	if err != nil {
		t.Fatalf("Failed to parse mock registry URL: %v", err)
	}
	registryHost := parsedURL.Host

	ctx := metrics.WithMetrics(context.Background(), "oci_test")
	mc := metrics.FromContext(ctx, "oci_test")
	counter, err := mc.RegisterCounter(ctx, ArtifactErrorsCounter)
	if err != nil {
		t.Fatalf("failed to register counter: %v", err)
	}

	rcOpts := append(getRegClientOptions(), regclient.WithConfigHost(config.Host{
		Name:     registryHost,
		Hostname: registryHost,
		TLS:      config.TLSDisabled,
	}))
	c := NewOCIRegistryCollector(ctx, toRegistryDataSource(t, []string{registryHost}), false, 0, rcOpts...).WithMetrics(mc)

	docChan := make(chan *processor.Document, 10)
	if err := c.RetrieveArtifacts(ctx, docChan); err != nil {
		t.Fatalf("RetrieveArtifacts() error = %v", err)
	}

	counterVec, ok := counter.(prometheus.Collector)
	if !ok {
		t.Fatal("counter should implement prometheus.Collector")
	}
	if err := testutil.CollectAndCompare(counterVec, strings.NewReader(`
		# HELP guac_oci_test_oci_artifact_errors Counter for oci_test_oci_artifact_errors
		# TYPE guac_oci_test_oci_artifact_errors counter
		guac_oci_test_oci_artifact_errors 1
	`)); err != nil {
		t.Errorf("unexpected metric state: %v", err)
	}
}

// docker buildx --provenance stores the SLSA provenance as an attestation manifest
// of the image index, not as a referrer or a fallback tag.
func TestOCICollectorBuildxIndexAttestation(t *testing.T) {
	ctx := context.Background()

	imageLayerBytes := []byte("mock image layer content")
	imageLayerDigest := digest.FromBytes(imageLayerBytes)
	imageBytes, err := json.Marshal(v1.Manifest{
		Versioned: v1.ManifestSchemaVersion,
		MediaType: mediatype.OCI1Manifest,
		Config: descriptor.Descriptor{
			MediaType: mediatype.OCI1ImageConfig,
			Digest:    digest.FromString("mock image config"),
			Size:      1,
		},
		Layers: []descriptor.Descriptor{{
			MediaType: mediatype.OCI1LayerGzip,
			Digest:    imageLayerDigest,
			Size:      int64(len(imageLayerBytes)),
		}},
	})
	if err != nil {
		t.Fatalf("failed to marshal image manifest: %v", err)
	}
	imageDigest := digest.FromBytes(imageBytes)

	provenanceBytes := []byte(`{"_type":"https://in-toto.io/Statement/v0.1",` +
		`"predicateType":"https://slsa.dev/provenance/v0.2",` +
		`"subject":[{"name":"pkg:docker/app@latest?platform=linux%2Famd64","digest":{"sha256":"` + imageDigest.Encoded() + `"}}],` +
		`"predicate":{"builder":{"id":""},"buildType":"https://mobyproject.org/buildkit@v1"}}`)
	provenanceDigest := digest.FromBytes(provenanceBytes)
	attestationBytes, err := json.Marshal(v1.Manifest{
		Versioned: v1.ManifestSchemaVersion,
		MediaType: mediatype.OCI1Manifest,
		Config: descriptor.Descriptor{
			MediaType: mediatype.OCI1ImageConfig,
			Digest:    digest.FromString("mock attestation config"),
			Size:      1,
		},
		Layers: []descriptor.Descriptor{{
			MediaType:   InTotoJson,
			Digest:      provenanceDigest,
			Size:        int64(len(provenanceBytes)),
			Annotations: map[string]string{"in-toto.io/predicate-type": "https://slsa.dev/provenance/v0.2"},
		}},
	})
	if err != nil {
		t.Fatalf("failed to marshal attestation manifest: %v", err)
	}
	attestationDigest := digest.FromBytes(attestationBytes)

	indexBytes, err := json.Marshal(v1.Index{
		Versioned: v1.ManifestSchemaVersion,
		MediaType: mediatype.OCI1ManifestList,
		Manifests: []descriptor.Descriptor{
			{
				MediaType: mediatype.OCI1Manifest,
				Digest:    imageDigest,
				Size:      int64(len(imageBytes)),
				Platform:  &platform.Platform{OS: "linux", Architecture: "amd64"},
			},
			{
				MediaType: mediatype.OCI1Manifest,
				Digest:    attestationDigest,
				Size:      int64(len(attestationBytes)),
				Platform:  &platform.Platform{OS: "unknown", Architecture: "unknown"},
				Annotations: map[string]string{
					dockerReferenceTypeAnnotation: dockerAttestationManifest,
					"vnd.docker.reference.digest": imageDigest.String(),
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("failed to marshal image index: %v", err)
	}
	indexDigest := digest.FromBytes(indexBytes)

	registry := mockregistry.NewMockRegistry(&mockregistry.RegistryContent{
		Repositories: map[string]*mockregistry.RepositoryContent{
			"app": {
				Tags: map[string]string{"latest": indexDigest.String()},
				Manifests: map[string]mockregistry.ManifestContent{
					indexDigest.String():       {Content: indexBytes, MediaType: mediatype.OCI1ManifestList, Digest: indexDigest},
					imageDigest.String():       {Content: imageBytes, MediaType: mediatype.OCI1Manifest, Digest: imageDigest},
					attestationDigest.String(): {Content: attestationBytes, MediaType: mediatype.OCI1Manifest, Digest: attestationDigest},
				},
				Blobs: map[string][]byte{
					imageLayerDigest.String(): imageLayerBytes,
					provenanceDigest.String(): provenanceBytes,
				},
			},
		},
	})
	defer registry.Close()

	parsedURL, err := url.Parse(registry.URL())
	if err != nil {
		t.Fatalf("failed to parse mock registry URL: %v", err)
	}
	registryHost := parsedURL.Host

	ds, err := inmemsource.NewInmemDataSources(&datasource.DataSources{
		OciDataSources: []datasource.Source{{Value: registryHost + "/app:latest"}},
	})
	if err != nil {
		t.Fatalf("failed to create data source: %v", err)
	}
	rcOpts := append(getRegClientOptions(), regclient.WithConfigHost(config.Host{
		Name:     registryHost,
		Hostname: registryHost,
		TLS:      config.TLSDisabled,
	}))
	c := NewOCICollector(ctx, ds, false, 0, rcOpts...)

	docChannel := make(chan *processor.Document, 10)
	if err := c.RetrieveArtifacts(ctx, docChannel); err != nil {
		t.Fatalf("RetrieveArtifacts() error = %v", err)
	}
	close(docChannel)
	var docs []*processor.Document
	for doc := range docChannel {
		docs = append(docs, doc)
	}

	if len(docs) != 1 {
		t.Fatalf("collected %d documents, want 1", len(docs))
	}
	doc := docs[0]
	if string(doc.Blob) != string(provenanceBytes) {
		t.Errorf("doc.Blob = %s, want the SLSA provenance statement", doc.Blob)
	}
	wantSource := fmt.Sprintf("%s/app@%s", registryHost, attestationDigest)
	if doc.SourceInformation.Source != wantSource {
		t.Errorf("doc.SourceInformation.Source = %v, want %v", doc.SourceInformation.Source, wantSource)
	}
	docType, _, err := guesser.GuessDocument(ctx, doc)
	if err != nil {
		t.Fatalf("GuessDocument() error = %v", err)
	}
	if docType != processor.DocumentITE6SLSA {
		t.Errorf("guessed document type = %v, want %v", docType, processor.DocumentITE6SLSA)
	}
	if !c.isDigestCollected(registryHost+"/app", attestationDigest.String()) {
		t.Errorf("attestation manifest %s not marked as collected", attestationDigest)
	}
}

// A manifest the registry lists by digest exists, so failing to get it must be
// reported instead of silently dropping the document.
func TestOCICollectorReportsMissingListedManifest(t *testing.T) {
	ctx := context.Background()

	imageBytes, err := json.Marshal(v1.Manifest{
		Versioned: v1.ManifestSchemaVersion,
		MediaType: mediatype.OCI1Manifest,
		Config: descriptor.Descriptor{
			MediaType: mediatype.OCI1ImageConfig,
			Digest:    digest.FromString("mock image config"),
			Size:      1,
		},
	})
	if err != nil {
		t.Fatalf("failed to marshal image manifest: %v", err)
	}
	imageDigest := digest.FromBytes(imageBytes)
	attestationDigest := digest.FromString("attestation manifest the registry cannot serve")

	indexBytes, err := json.Marshal(v1.Index{
		Versioned: v1.ManifestSchemaVersion,
		MediaType: mediatype.OCI1ManifestList,
		Manifests: []descriptor.Descriptor{
			{
				MediaType: mediatype.OCI1Manifest,
				Digest:    imageDigest,
				Size:      int64(len(imageBytes)),
				Platform:  &platform.Platform{OS: "linux", Architecture: "amd64"},
			},
			{
				MediaType: mediatype.OCI1Manifest,
				Digest:    attestationDigest,
				Size:      1,
				Platform:  &platform.Platform{OS: "unknown", Architecture: "unknown"},
				Annotations: map[string]string{
					dockerReferenceTypeAnnotation: dockerAttestationManifest,
					"vnd.docker.reference.digest": imageDigest.String(),
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("failed to marshal image index: %v", err)
	}
	indexDigest := digest.FromBytes(indexBytes)

	registry := mockregistry.NewMockRegistry(&mockregistry.RegistryContent{
		Repositories: map[string]*mockregistry.RepositoryContent{
			"app": {
				Tags: map[string]string{"latest": indexDigest.String()},
				Manifests: map[string]mockregistry.ManifestContent{
					indexDigest.String(): {Content: indexBytes, MediaType: mediatype.OCI1ManifestList, Digest: indexDigest},
					imageDigest.String(): {Content: imageBytes, MediaType: mediatype.OCI1Manifest, Digest: imageDigest},
				},
			},
		},
	})
	defer registry.Close()

	parsedURL, err := url.Parse(registry.URL())
	if err != nil {
		t.Fatalf("failed to parse mock registry URL: %v", err)
	}
	registryHost := parsedURL.Host

	ds, err := inmemsource.NewInmemDataSources(&datasource.DataSources{
		OciDataSources: []datasource.Source{{Value: registryHost + "/app:latest"}},
	})
	if err != nil {
		t.Fatalf("failed to create data source: %v", err)
	}
	rcOpts := append(getRegClientOptions(), regclient.WithConfigHost(config.Host{
		Name:     registryHost,
		Hostname: registryHost,
		TLS:      config.TLSDisabled,
	}))
	c := NewOCICollector(ctx, ds, false, 0, rcOpts...)

	docChannel := make(chan *processor.Document, 10)
	err = c.RetrieveArtifacts(ctx, docChannel)
	if err == nil || !strings.Contains(err.Error(), attestationDigest.String()) {
		t.Fatalf("RetrieveArtifacts() error = %v, want an error naming %s", err, attestationDigest)
	}
}
