//
// Copyright 2026 The GUAC Authors.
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

package backend

import (
	"cmp"
	"context"
	stdsql "database/sql"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"

	"entgo.io/ent/dialect/sql"
	"github.com/google/uuid"
	"github.com/guacsec/guac/pkg/assembler/backends/ent"
	"github.com/guacsec/guac/pkg/assembler/backends/ent/predicate"
	sa "github.com/guacsec/guac/pkg/assembler/backends/ent/safetyassertion"
	sd "github.com/guacsec/guac/pkg/assembler/backends/ent/safetyassertiondocument"
	"github.com/guacsec/guac/pkg/assembler/backends/helper"
	"github.com/guacsec/guac/pkg/assembler/graphql/model"
	packageurl "github.com/package-url/packageurl-go"
)

func safetyAssertionID(value string) (uuid.UUID, error) {
	id := fromGlobalID(value)
	if id.nodeType != sa.Table {
		return uuid.Nil, fmt.Errorf("expected a safety assertion ID")
	}
	return uuid.Parse(id.id)
}

type safetyDocumentKey struct {
	algorithm string
	digest    string
}

type preparedSafetyAssertion struct {
	model.SafetyAssertionInputSpec
	hash  string
	index int
}

func (a preparedSafetyAssertion) documentKey() safetyDocumentKey {
	return safetyDocumentKey{a.DocumentDigestAlgorithm, a.DocumentDigest}
}

func (b *EntBackend) IngestSafetyAssertion(ctx context.Context, input model.SafetyAssertionInputSpec) (string, error) {
	ids, err := b.IngestSafetyAssertions(ctx, []*model.SafetyAssertionInputSpec{&input})
	if err != nil {
		return "", err
	}
	return ids[0], nil
}

func (b *EntBackend) IngestSafetyAssertions(ctx context.Context, inputs []*model.SafetyAssertionInputSpec) ([]string, error) {
	ids := make([]string, len(inputs))
	if len(inputs) == 0 {
		return ids, nil
	}
	prepared := make([]preparedSafetyAssertion, 0, len(inputs))
	for i, input := range inputs {
		if input == nil {
			return nil, fmt.Errorf("safety assertion at index %d is missing", i)
		}
		a, hash, err := helper.NormalizeSafetyAssertion(*input)
		if err != nil {
			return nil, fmt.Errorf("safety assertion at index %d: %w", i, err)
		}
		prepared = append(prepared, preparedSafetyAssertion{SafetyAssertionInputSpec: a, hash: hash, index: i})
	}
	// Lock shared document and assertion keys in a consistent order across batches.
	slices.SortStableFunc(prepared, func(a, b preparedSafetyAssertion) int {
		return cmp.Or(cmp.Compare(a.DocumentDigestAlgorithm, b.DocumentDigestAlgorithm),
			cmp.Compare(a.DocumentDigest, b.DocumentDigest), cmp.Compare(a.AssertionID, b.AssertionID))
	})
	_, err := WithinTX(ctx, b.client, func(ctx context.Context) (*[]string, error) {
		tx := ent.TxFromContext(ctx)
		// Keep the widest INSERT below PostgreSQL's bind-parameter limit.
		for _, batch := range chunk(prepared, 1000) {
			if err := ingestSafetyAssertionBatch(ctx, tx, batch, ids); err != nil {
				return nil, err
			}
		}
		return &ids, nil
	})
	if err != nil {
		return nil, err
	}
	return ids, nil
}

func ingestSafetyDocuments(ctx context.Context, tx *ent.Tx, batch []preparedSafetyAssertion) (map[safetyDocumentKey]*ent.SafetyAssertionDocument, error) {
	builders := make([]*ent.SafetyAssertionDocumentCreate, 0, len(batch))
	keys := make([]predicate.SafetyAssertionDocument, 0, len(batch))
	for i, a := range batch {
		key := a.documentKey()
		if i > 0 && key == batch[i-1].documentKey() {
			continue
		}
		id := generateUUIDKey([]byte(key.algorithm + ":" + key.digest))
		builders = append(builders, tx.SafetyAssertionDocument.Create().SetID(id).
			SetDigestAlgorithm(key.algorithm).SetDigest(key.digest).
			SetDocumentRef(a.DocumentRef).SetOrigin(a.Origin).SetCollector(a.Collector).
			SetNillableSourceAuthority(a.SourceAuthority))
		keys = append(keys, sd.And(sd.DigestAlgorithm(key.algorithm), sd.Digest(key.digest)))
	}
	err := tx.SafetyAssertionDocument.CreateBulk(builders...).
		OnConflict(sql.ConflictColumns(sd.FieldDigestAlgorithm, sd.FieldDigest)).DoNothing().Exec(ctx)
	if err != nil && !errors.Is(err, stdsql.ErrNoRows) {
		return nil, fmt.Errorf("ingest safety assertion documents: %w", err)
	}
	rows, err := tx.SafetyAssertionDocument.Query().Where(sd.Or(keys...)).All(ctx)
	if err != nil {
		return nil, err
	}
	documents := make(map[safetyDocumentKey]*ent.SafetyAssertionDocument, len(rows))
	for _, row := range rows {
		documents[safetyDocumentKey{row.DigestAlgorithm, row.Digest}] = row
	}
	return documents, nil
}

func ingestSafetyAssertionBatch(ctx context.Context, tx *ent.Tx, batch []preparedSafetyAssertion, ids []string) error {
	documents, err := ingestSafetyDocuments(ctx, tx, batch)
	if err != nil {
		return err
	}

	type assertionKey struct {
		documentID  uuid.UUID
		assertionID string
	}
	builders := make([]*ent.SafetyAssertionCreate, 0, len(batch))
	keys := make([]predicate.SafetyAssertion, 0, len(batch))
	hashes := make(map[assertionKey]string, len(batch))
	for _, a := range batch {
		document := documents[a.documentKey()]
		if document == nil {
			return fmt.Errorf("document missing for safety assertion %q", a.AssertionID)
		}
		if document.DocumentRef != a.DocumentRef || document.Origin != a.Origin || document.Collector != a.Collector || !reflect.DeepEqual(document.SourceAuthority, a.SourceAuthority) {
			return fmt.Errorf("conflicting provenance for safety assertion document")
		}
		key := assertionKey{document.ID, a.AssertionID}
		if hash, seen := hashes[key]; seen {
			if hash != a.hash {
				return fmt.Errorf("conflicting content for assertion %q in the same document", a.AssertionID)
			}
			continue
		}
		hashes[key] = a.hash
		id := generateUUIDKey([]byte(document.ID.String() + ":" + a.AssertionID))
		builders = append(builders, tx.SafetyAssertion.Create().SetID(id).SetDocumentID(document.ID).
			SetAssertionID(a.AssertionID).SetContentHash(a.hash).
			SetSafetyRelevance(sa.SafetyRelevance(a.SafetyRelevance)).
			SetNillableClassificationScheme(a.ClassificationScheme).SetNillableClassificationValue(a.ClassificationValue).
			SetRationale(a.Rationale).SetDecisionStatus(sa.DecisionStatus(a.DecisionStatus)).SetNillableReviewer(a.Reviewer).
			SetAssertedAt(a.AssertedAt).SetNillableValidUntil(a.ValidUntil).
			SetProductPurl(a.ProductPurl).SetComponentPurl(a.ComponentPurl).SetNillableComponentBomRef(a.ComponentBomRef).
			SetNillableComponentDigestAlgorithm(a.ComponentDigestAlgorithm).SetNillableComponentDigest(a.ComponentDigest).
			SetEvidence(a.Evidence))
		keys = append(keys, sa.And(sa.DocumentID(document.ID), sa.AssertionID(a.AssertionID)))
	}
	err = tx.SafetyAssertion.CreateBulk(builders...).
		OnConflict(sql.ConflictColumns(sa.FieldDocumentID, sa.FieldAssertionID)).DoNothing().Exec(ctx)
	if err != nil && !errors.Is(err, stdsql.ErrNoRows) {
		return fmt.Errorf("ingest safety assertions: %w", err)
	}

	// Read by natural key to verify authored content and preserve existing IDs.
	rows, err := tx.SafetyAssertion.Query().Where(sa.Or(keys...)).
		Select(sa.FieldID, sa.FieldDocumentID, sa.FieldAssertionID, sa.FieldContentHash).All(ctx)
	if err != nil {
		return err
	}
	persisted := make(map[assertionKey]string, len(rows))
	for _, row := range rows {
		key := assertionKey{row.DocumentID, row.AssertionID}
		if row.ContentHash != hashes[key] {
			return fmt.Errorf("conflicting content for assertion %q in the same document", row.AssertionID)
		}
		persisted[key] = toGlobalID(sa.Table, row.ID.String())
	}
	if len(persisted) != len(hashes) {
		return fmt.Errorf("some ingested safety assertions could not be read back")
	}
	for _, a := range batch {
		ids[a.index] = persisted[assertionKey{documents[a.documentKey()].ID, a.AssertionID}]
	}
	return nil
}

func safetyAssertionPredicates(spec *model.SafetyAssertionSpec) ([]predicate.SafetyAssertion, error) {
	if spec == nil {
		return nil, nil
	}
	p := []predicate.SafetyAssertion{}
	if spec.ID != nil {
		id, err := safetyAssertionID(*spec.ID)
		if err != nil {
			return nil, err
		}
		p = append(p, sa.ID(id))
	}
	if spec.AssertionID != nil {
		p = append(p, sa.AssertionID(*spec.AssertionID))
	}
	for _, v := range []struct {
		value     *string
		predicate func(string) predicate.SafetyAssertion
	}{
		{spec.ProductPurl, sa.ProductPurl}, {spec.ComponentPurl, sa.ComponentPurl},
	} {
		if v.value == nil {
			continue
		}
		parsed, err := packageurl.FromString(*v.value)
		if err != nil || parsed.Version == "" {
			return nil, fmt.Errorf("PURL filters require a complete versioned identity")
		}
		p = append(p, v.predicate(parsed.ToString()))
	}
	if spec.SafetyRelevance != nil {
		if !spec.SafetyRelevance.IsValid() {
			return nil, fmt.Errorf("invalid safety relevance")
		}
		p = append(p, sa.SafetyRelevanceEQ(sa.SafetyRelevance(*spec.SafetyRelevance)))
	}
	if spec.DecisionStatus != nil {
		if !spec.DecisionStatus.IsValid() {
			return nil, fmt.Errorf("invalid decision status")
		}
		p = append(p, sa.DecisionStatusEQ(sa.DecisionStatus(*spec.DecisionStatus)))
	}
	if spec.CorrelationStatus != nil {
		if !spec.CorrelationStatus.IsValid() {
			return nil, fmt.Errorf("invalid correlation status")
		}
		p = append(p, sa.CorrelationStatusEQ(sa.CorrelationStatus(*spec.CorrelationStatus)))
	}
	if spec.ClassificationScheme != nil {
		p = append(p, sa.ClassificationScheme(*spec.ClassificationScheme))
	}
	if spec.ClassificationValue != nil {
		p = append(p, sa.ClassificationValue(*spec.ClassificationValue))
	}
	d := []predicate.SafetyAssertionDocument{}
	if spec.SourceAuthority != nil {
		d = append(d, sd.SourceAuthority(*spec.SourceAuthority))
	}
	if spec.Origin != nil {
		d = append(d, sd.Origin(*spec.Origin))
	}
	if spec.DocumentDigestAlgorithm != nil {
		d = append(d, sd.DigestAlgorithm(strings.ToLower(*spec.DocumentDigestAlgorithm)))
	}
	if spec.DocumentDigest != nil {
		d = append(d, sd.Digest(strings.ToLower(*spec.DocumentDigest)))
	}
	if len(d) > 0 {
		p = append(p, sa.HasDocumentWith(d...))
	}
	return p, nil
}

func (b *EntBackend) SafetyAssertions(ctx context.Context, spec *model.SafetyAssertionSpec) ([]*model.SafetyAssertion, error) {
	p, err := safetyAssertionPredicates(spec)
	if err != nil {
		return nil, err
	}
	rows, err := safetyAssertionObjects(b.client.SafetyAssertion.Query().Where(p...)).Order(ent.Asc(sa.FieldID)).All(ctx)
	if err != nil {
		return nil, err
	}
	results := make([]*model.SafetyAssertion, 0, len(rows))
	for _, row := range rows {
		results = append(results, toModelSafetyAssertion(row))
	}
	return results, nil
}

func (b *EntBackend) SafetyAssertionList(ctx context.Context, spec model.SafetyAssertionSpec, after *string, first *int) (*model.SafetyAssertionConnection, error) {
	if first != nil && *first < 0 {
		return nil, fmt.Errorf("first must be nonnegative")
	}
	var cursor *ent.Cursor
	if after != nil {
		id, err := safetyAssertionID(*after)
		if err != nil {
			return nil, err
		}
		cursor = &ent.Cursor{ID: id}
	}
	p, err := safetyAssertionPredicates(&spec)
	if err != nil {
		return nil, err
	}
	conn, err := safetyAssertionObjects(b.client.SafetyAssertion.Query().Where(p...)).Paginate(ctx, cursor, first, nil, nil)
	if err != nil {
		return nil, err
	}
	result := &model.SafetyAssertionConnection{TotalCount: conn.TotalCount, PageInfo: &model.PageInfo{HasNextPage: conn.PageInfo.HasNextPage}, Edges: []*model.SafetyAssertionEdge{}}
	for _, edge := range conn.Edges {
		result.Edges = append(result.Edges, &model.SafetyAssertionEdge{Cursor: toGlobalID(sa.Table, edge.Cursor.ID.String()), Node: toModelSafetyAssertion(edge.Node)})
	}
	if conn.PageInfo.StartCursor != nil {
		start := toGlobalID(sa.Table, conn.PageInfo.StartCursor.ID.String())
		result.PageInfo.StartCursor = &start
	}
	if conn.PageInfo.EndCursor != nil {
		end := toGlobalID(sa.Table, conn.PageInfo.EndCursor.ID.String())
		result.PageInfo.EndCursor = &end
	}
	return result, nil
}

func toModelSafetyAssertion(row *ent.SafetyAssertion) *model.SafetyAssertion {
	doc := row.Edges.Document
	evidence := make([]*model.SafetyEvidenceReference, 0, len(row.Evidence))
	for _, e := range row.Evidence {
		evidence = append(evidence, &model.SafetyEvidenceReference{EvidenceID: e.EvidenceID, URI: e.URI, DigestAlgorithm: e.DigestAlgorithm, Digest: e.Digest})
	}
	var binding *model.SafetyAssertionBinding
	if row.CorrelationStatus == sa.CorrelationStatusMATCHED && row.Edges.ResolvedProduct != nil && row.Edges.ResolvedComponent != nil && row.MatchedBy != nil && row.ResolvedAt != nil {
		binding = &model.SafetyAssertionBinding{
			Product:   toModelPackage(backReferencePackageVersion(row.Edges.ResolvedProduct)),
			Component: toModelPackage(backReferencePackageVersion(row.Edges.ResolvedComponent)),
			MatchedBy: *row.MatchedBy, ResolvedAt: *row.ResolvedAt,
		}
	}
	return &model.SafetyAssertion{
		ID: toGlobalID(sa.Table, row.ID.String()), AssertionID: row.AssertionID,
		SafetyRelevance: model.SafetyRelevance(row.SafetyRelevance), ClassificationScheme: row.ClassificationScheme, ClassificationValue: row.ClassificationValue,
		Rationale: row.Rationale, DecisionStatus: model.SafetyDecisionStatus(row.DecisionStatus), Reviewer: row.Reviewer, AssertedAt: row.AssertedAt, ValidUntil: row.ValidUntil,
		Target: &model.SafetyAssertionTarget{ProductPurl: row.ProductPurl, ComponentPurl: row.ComponentPurl, ComponentBomRef: row.ComponentBomRef,
			ComponentDigestAlgorithm: row.ComponentDigestAlgorithm, ComponentDigest: row.ComponentDigest, CorrelationStatus: model.SafetyCorrelationStatus(row.CorrelationStatus), CorrelationReason: row.CorrelationReason, LastEvaluatedAt: row.LastEvaluatedAt},
		Binding:  binding,
		Evidence: evidence, SourceAuthority: doc.SourceAuthority, Origin: doc.Origin, Collector: doc.Collector, DocumentRef: doc.DocumentRef,
		DocumentDigestAlgorithm: doc.DigestAlgorithm, DocumentDigest: doc.Digest,
	}
}

func safetyAssertionObjects(query *ent.SafetyAssertionQuery) *ent.SafetyAssertionQuery {
	return query.WithDocument().WithResolvedProduct(withPackageVersionTree()).WithResolvedComponent(withPackageVersionTree())
}
