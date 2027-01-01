package main

import "os"

const (
	cloudReleaseInputs = "/release-inputs"
	cloudReleaseDrafts = "/release-drafts"
)

type releaseStorage struct {
	input, drafts string
	managed       bool
}

func configuredReleaseStorage() releaseStorage {
	switch os.Getenv("CHEZHI_RELEASE_STORAGE") {
	case "":
		return legacyReleaseStorage(clientReleaseRoot())
	case "readonly":
		return releaseStorage{input: cloudReleaseInputs, managed: true}
	case "drafts":
		return releaseStorage{input: cloudReleaseInputs, drafts: cloudReleaseDrafts, managed: true}
	default:
		return releaseStorage{managed: true}
	}
}

func legacyReleaseStorage(root string) releaseStorage {
	return releaseStorage{input: root, drafts: root}
}

func (s releaseStorage) writable() bool {
	if !s.managed {
		return s.drafts != ""
	}
	return privateReleaseDirectory(s.drafts) && releaseFilesystemWritable(s.drafts)
}

func privateReleaseDirectory(path string) bool {
	dir, err := os.Lstat(path)
	return err == nil && dir.IsDir() && dir.Mode().Perm()&0077 == 0
}

// SourceCode and SourceHint explain safe, owner-visible recovery states.
// None of the hints expose filesystem paths, contents, or verifier errors.
type releaseSourceDiagnostic struct {
	SourceCode, SourceHint string
}

func releaseSource(code string) releaseSourceDiagnostic {
	var hint string
	switch code {
	case "source_unconfigured":
		hint = "请联系部署维护人员配置版本来源。"
	case "source_unavailable":
		hint = "请联系部署维护人员检查版本输入目录及访问权限。"
	case "source_empty":
		hint = "该渠道尚无签名清单。"
	case "source_incomplete":
		hint = "请核对签名清单、签名文件及所需的可信公钥。"
	case "source_unverified":
		hint = "清单格式或信任校验未通过，未展示其中的版本资料。"
	case "expired":
		hint = "此清单仅供历史核对。"
	case "withdrawn":
		hint = "签名清单已暂停提供更新。"
	case "source_pending":
		hint = "独立来源待接入。"
	}
	return releaseSourceDiagnostic{SourceCode: code, SourceHint: hint}
}
