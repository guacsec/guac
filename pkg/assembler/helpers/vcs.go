//
// Copyright 2023 The GUAC Authors.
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

package helpers

import (
	"encoding/hex"
	"fmt"
	"net/url"
	"strings"

	model "github.com/guacsec/guac/pkg/assembler/clients/generated"
)

// Following the definition of VCS uri from the SPDX documentation:
// https://spdx.github.io/spdx-spec/v2.3/package-information/#771-description
//
// <vcs_tool>+<transport>://<host_name>[/<path_to_repository>][@<revision_tag_or_branch>][#<sub_path>]

func IsVcs(s string) bool {
	_, err := VcsToSrc(s)
	return err == nil
}

func VcsToSrc(vcsUri string) (*model.SourceInputSpec, error) {
	u, err := url.Parse(vcsUri)
	if err != nil {
		return nil, err
	}

	m := &model.SourceInputSpec{}

	if u.Scheme == "https" {
		if u.Host == "go.googlesource.com" || u.Host == "github.com" || u.Host == "gitlab.com" || strings.Contains(u.Host, "bitbucket") {
			m.Type = "git"
		} else {
			return nil, fmt.Errorf("scheme has unknown source type: %s", u.Host)
		}
	} else {
		// Should be <vcs_tool>+<transport>
		schemeSp := strings.Split(u.Scheme, "+")
		if len(schemeSp) != 2 {
			return nil, fmt.Errorf("scheme should be in format <vcs_tool>+<transport>, got %s", u.Scheme)
		}
		m.Type = schemeSp[0]
	}
	m.Namespace = u.Host

	// The revision follows the repository path and may itself contain
	// slashes (for example refs/tags/v1.0.0), so separate it before
	// splitting the repository path into namespace and name.
	path := u.Path
	revision := ""
	if idx := strings.Index(path, "@"); idx >= 0 {
		revision = path[idx+1:]
		path = path[:idx]
		if strings.Contains(revision, "@") {
			return nil, fmt.Errorf("uri contains more than 1 @")
		}
	}

	idx := strings.LastIndex(path, "/")
	if idx > 0 {
		m.Name = path[idx+1:]
		m.Namespace += path[:idx]
	} else {
		m.Name = strings.TrimPrefix(path, "/")
	}

	// Based on the issue https://github.com/guacsec/guac/issues/1413, we need to ensure
	// that the .git suffix is removed from the repository name. This is because some
	// repository URLs might include the .git suffix which is not expected by certain endpoints.
	m.Name = strings.TrimSuffix(m.Name, ".git")

	if revision != "" {
		if isCommit(revision) {
			m.Commit = &revision
		} else {
			m.Tag = &revision
		}
	}

	return m, nil
}

func isCommit(s string) bool {
	// for now assume commit is sha1 string
	if len(s) != 160/4 {
		return false
	}

	_, err := hex.DecodeString(s)
	return err == nil
}
