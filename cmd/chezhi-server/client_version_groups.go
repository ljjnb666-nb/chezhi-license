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

// These rows describe signed local catalogs. Distribution evidence and
// editorial revisions stay in their separate source and existing workflow.
func clientVersionGroups(entries []clientReleaseView) []clientVersionGroupView {
	stable := clientVersionSourceView{
		Channel: "stable", Label: "本地正式渠道清单", Status: "source_unavailable", State: "版本来源不可用",
	}
	internal := clientVersionSourceView{
		Channel: "internal", Label: "本地内部验收清单", Status: "source_unavailable", State: "版本来源不可用",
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
				{Channel: "public-stable", Label: "公开正式发布", Status: "source_pending", State: "独立来源待接入"},
			}},
			{ID: "preview", Label: "先行版", EmptyLabel: "先行版未配置"},
			{ID: "internal", Label: "内部验收", Sources: []clientVersionSourceView{internal}},
		},
	}}
}

func (source *clientVersionSourceView) projectCatalog(entry clientReleaseView) {
	source.Status, source.State, source.Warning = entry.Status, entry.State, entry.Warning
	if entry.Sequence == 0 {
		return
	}
	source.Catalog = &clientVersionCatalogView{
		Sequence: entry.Sequence,
		IssuedAt: entry.IssuedAt,
		Expires:  entry.Expires,
		Digest:   entry.Digest,
		Release:  entry.Release,
	}
}
