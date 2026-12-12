package main

import (
    "encoding/json"
    "regexp"
    "time"
)

const cloudControllerSchema="chezhi.cloud.controller-status.v1"
var cloudDigestPattern=regexp.MustCompile("^[0-9a-f]{64}$")

type cloudControllerView struct{
    Fresh bool
    Sample, State, Lifecycle, Backup string
}

func parseCloudController(raw []byte,node,deployment,manifest string,now time.Time)*cloudControllerView{
    if len(raw)>cloudResourceLimit||!cloudValidNode(node)||!cloudValidNode(deployment)||
        !cloudDigestPattern.MatchString(manifest)||manifest=="0000000000000000000000000000000000000000000000000000000000000000"{return nil}
    o,ok:=cloudObject(raw,"schema","node_id","deployment_id","manifest_sha256","sampled_at_unix","state","lifecycle","daily_backup")
    if !ok{return nil}
    for key,want:=range map[string]string{"schema":cloudControllerSchema,"node_id":node,"deployment_id":deployment,"manifest_sha256":manifest}{
        var value string
        if json.Unmarshal(o[key],&value)!=nil||value!=want{return nil}
    }
    unix,ok:=cloudUint(o["sampled_at_unix"],7258118400)
    if !ok||unix<946684800||int64(unix)>now.Unix(){return nil}
    labels:=map[string]map[string]string{
        "state":{"hold":"待人工核验","busy":"事务处理中","uninitialized":"尚无控制器记录","recorded":"运行事务已记录","maintenance":"维护状态已记录"},
        "lifecycle":{"unknown":"未知","start_recorded":"启动已记录","stop_recorded":"停止已记录","install_recorded":"安装已记录","activation_recorded":"版本激活已记录","upgrade_recorded":"升级已记录","pending":"待事务确认","ready":"待后续事务步骤"},
        "daily_backup":{"unknown":"未知","missing":"暂无备份记录","recorded_today":"今日备份已记录","daily_due":"待今日备份","identity_hold":"备份身份待核验","clock_hold":"备份时间待核验","reconciliation_required":"备份事务待确认"},
    }
    display:=map[string]string{}
    for key,allowed:=range labels{
        var value string
        if json.Unmarshal(o[key],&value)!=nil||allowed[value]==""{return nil}
        display[key]=allowed[value]
    }
    view:=&cloudControllerView{Sample:time.Unix(int64(unix),0).UTC().Format("2006-01-02 15:04:05")+" UTC"}
    if now.Unix()-int64(unix)>180{return view}
    view.Fresh=true
    view.State,view.Lifecycle,view.Backup=display["state"],display["lifecycle"],display["daily_backup"]
    return view
}
