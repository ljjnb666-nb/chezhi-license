package main

import (
	"sort"
	"strings"
	"time"

	"chezhi.local/licenseprototype/updatefeed"
)

type releaseOutcomeRow struct {
	Action, Result string
	Count          uint64
}

type releaseOutcomeReport struct {
	Day  string
	Rows []releaseOutcomeRow
}

var releaseOutcomeActions = map[string]string{"check": "检查更新", "stage": "下载安装包", "install": "应用更新"}
var releaseOutcomeResults = map[string]string{
	"offer": "有可用更新", "no_offer": "无适用更新", "ready": "安装包已核验", "applied": "已安装并确认启动",
	"state_changed": "发布状态已变更", "distribution": "分发连接中断", "publisher": "发布者校验失败",
	"space": "磁盘空间不足", "occupied": "程序或文件仍占用", "rolled_back": "已回滚旧版", "other": "其他错误",
}

func readReleaseOutcomes(root, channel string, now time.Time) *releaseOutcomeReport {
	summary, err := updatefeed.ParseOutcomeSummary(readReleaseFile(root, channel+".outcomes.json", 2048))
	if err != nil || summary.Channel != channel || summary.Day > now.UTC().Format(time.DateOnly) {
		return nil
	}
	keys := make([]string, 0, len(summary.Counts))
	for key := range summary.Counts {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	report := &releaseOutcomeReport{Day: summary.Day}
	for _, key := range keys {
		action, result, _ := strings.Cut(key, ".")
		report.Rows = append(report.Rows, releaseOutcomeRow{releaseOutcomeActions[action], releaseOutcomeResults[result], summary.Counts[key]})
	}
	return report
}
