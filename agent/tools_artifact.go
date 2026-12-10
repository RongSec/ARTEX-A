package agent

// register_artifact：把测试过程中发现的「材料」登记到任务空间。
//
// 为什么需要它：APP/小程序/源码包不是被测目标（那是 assets），而是接口与密钥的
// 来源。没有登记动作时，agent 解包完就丢了，人工既看不到落盘位置，也看不到从
// 里面提取了什么。这个工具让「发现 → 落盘 → 登记 → 出现在第三方资产页」闭环。
//
// 三种完整度（completeness，写在 meta 里）：
//   full    有包/有源码，可静态审计
//   partial 只有 AppID / 二维码 / 下载链接，拿不到包（只能抓包或线上测）
//   pointer 只有名字或一个指向（待补材料）

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

func (t *ToolSet) registerArtifact() actool.CoreTool {
	return t.writeExpTool("register_artifact",
		"把测试中发现的【材料】登记到任务的第三方资产：APP 包（.apk/.ipa）、小程序包（.wxapkg）、"+
			"源码包（.zip/仓库）、或只是一个线索（下载链接 / 小程序二维码 / AppID）。\n"+
			"**什么时候必须调**：① 从页面里发现了 app 下载链接或小程序二维码；② 解包/克隆完成、拿到了落盘路径；"+
			"③ 提取出接口或密钥之后（把 hosts/paths 写进 meta，人工在第三方资产页能看到）。\n"+
			"材料不是被测目标——被测目标用 insert_assets 登记；这里登记的是「从哪拿到的料」。\n"+
			"meta.completeness：full(有包可静态审计) / partial(只有 AppID 或下载链接) / pointer(只有名字)。",
		obj(map[string]any{
			"kind":       str("类型：app / miniprogram / source / other"),
			"name":       str("名称：文件名或应用名（同任务同 kind 同名会更新而不是重复插入）"),
			"path":       str("落盘路径（相对任务空间或绝对路径；只有线索时可留空）"),
			"origin":     str("discovered（测试中发现，默认）/ uploaded（人工上传）"),
			"size_bytes": intp("文件大小（字节，可省略）"),
			"sha256":     str("文件 SHA-256（可省略）"),
			"meta": map[string]any{
				"type":        "object",
				"description": "提取物与线索。常用字段：completeness(full|partial|pointer)、appid、download_url、qr_path、package、hosts(数组)、paths(数组)、note、tool(用了什么解包工具)",
			},
		}, "kind", "name"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Kind      string          `json:"kind"`
				Name      string          `json:"name"`
				Path      string          `json:"path"`
				Origin    string          `json:"origin"`
				SizeBytes int64           `json:"size_bytes"`
				SHA256    string          `json:"sha256"`
				Meta      json.RawMessage `json:"meta"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(fmt.Sprintf("参数不是合法 JSON：%v", err)), nil
			}
			a.Kind = strings.ToLower(strings.TrimSpace(a.Kind))
			switch a.Kind {
			case "app", "miniprogram", "source", "other":
			default:
				return actool.Errorf("kind 只能是 app / miniprogram / source / other"), nil
			}
			if strings.TrimSpace(a.Name) == "" {
				return actool.Errorf("name 不能为空"), nil
			}
			if a.Origin == "" {
				a.Origin = "discovered"
			}
			tid := t.ts.TaskIDOf()
			if tid <= 0 {
				return actool.Errorf("取不到任务 id，register_artifact 只能在任务内使用"), nil
			}
			id, err := t.ts.SaveArtifact(ctx, db.SaveTaskArtifactReq{
				TaskID: tid, Kind: a.Kind, Name: a.Name, Origin: a.Origin,
				Path: a.Path, SizeBytes: a.SizeBytes, SHA256: a.SHA256, Meta: a.Meta,
			})
			if err != nil {
				return actool.Errorf("登记失败：" + err.Error()), nil
			}
			return jsonResult(map[string]any{"id": id, "kind": a.Kind, "name": a.Name})
		})
}
