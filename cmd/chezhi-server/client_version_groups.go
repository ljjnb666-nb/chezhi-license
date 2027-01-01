package main

import (
	"time"

	"chezhi.local/licenseprototype/updatefeed"
)

type clientVersionGroupView struct {
	ID, Label string
	Tracks    []clientVersionTrackView
}

type clientVersionTrackView struct {
	ID, Label  string
	EmptyLabel string
	Sources    []clientVersionSourceView
}

type clientVersionSourceView struct {
	releaseSourceDiagnostic
	Channel, Label string
	Status, State  string
	Warning        string
	Catalog        *clientVersionCatalogView
}

type clientVersionCatalogView struct {
	Sequence uint64
	IssuedAt time.Time
	Expires  string
	Digest   string
	Release  *updatefeed.Release
}

func (catalog clientVersionCatalogView) PolicyLabel() string {
	if catalog.Release == nil {
		return ""
	}
	switch catalog.Release.Policy {
	case "normal":
		return "普通更新"
	case "recommended":
		return "推荐更新"
	}
	return "未知策略"
}

func (catalog clientVersionCatalogView) RolloutPercent() uint8 {
	if catalog.Release == nil {
		return 0
	}
	if catalog.Release.RolloutPercent == 0 {
		return 100
	}
	return catalog.Release.RolloutPercent
}

func (source clientVersionSourceView) HistoryURL() string {
	return releaseHistoryEntryURL(source.Channel)
}

// These rows describe signed local catalogs. Distribution evidence and
// editorial revisions stay in their separate source and existing workflow.
func clientVersionGroups(entries []clientReleaseView) []clientVersionGroupView {
	stable := clientVersionSourceView{
		releaseSourceDiagnostic: releaseSource("source_unconfigured"),
		Channel:                 "stable", Label: "本地正式渠道清单", Status: "source_unavailable", State: "版本来源不可用",
	}
	internal := clientVersionSourceView{
		releaseSourceDiagnostic: releaseSource("source_unconfigured"),
		Channel:                 "internal", Label: "本地内部验收清单", Status: "source_unavailable", State: "版本来源不可用",
	}
	for _, entry := range entries {
		switch entry.Channel {
		case "stable":
			stable.projectCatalog(entry)
		case "internal":
			internal.projectCatalog(entry)
		}
	}
	return []clientVersionGroupView{{
		ID:    "windows",
		Label: "Windows 客户端",
		Tracks: []clientVersionTrackView{
			{ID: "official", Label: "正式版", Sources: []clientVersionSourceView{
				stable,
				{releaseSourceDiagnostic: releaseSource("source_pending"), Channel: "public-stable", Label: "公开正式发布", Status: "source_pending", State: "独立来源待接入"},
			}},
			{ID: "preview", Label: "先行版", EmptyLabel: "先行版未配置"},
			{ID: "internal", Label: "内部验收", Sources: []clientVersionSourceView{internal}},
		},
	}}
}

func (source *clientVersionSourceView) projectCatalog(entry clientReleaseView) {
	source.Status, source.State, source.Warning = entry.Status, entry.State, entry.Warning
	source.releaseSourceDiagnostic = entry.releaseSourceDiagnostic
	source.Catalog = entry.Catalog()
}
