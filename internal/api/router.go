// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 小柿子 <newxsz@163.com>

package api

import (
	"io/fs"
	"net/http"
	"path"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"

	"fnwg/internal/model"
)

// GatewayPrefix 是飞牛统一网关分配给本应用的公开路径。
//
// 它由 apps/fn-wireguard/app/ui/config 的 gatewayPrefix 决定，两边必须一致；
// 之所以在代码里写死而不是读配置：它就是「对外契约」本身 ——
// 前端据此拼请求地址，一旦运行时可变，就会出现「页面按 A 前缀发请求、
// 网关按 B 前缀转发」这种完全无迹可循的故障。
const GatewayPrefix = "/app/fn-wireguard"

// Router 构建完整路由表（REST + 内嵌前端资源），同时服务两种入口：
//   - 直接访问端口：/api/v1/... 与 /...
//   - 飞牛统一网关：/app/fn-wireguard/api/v1/... 与 /app/fn-wireguard/...
//
// 两条通道共用同一份路由实现，因此不可能出现「网关下能用、端口下不能用」
// 这类只在一条路径上验证过的差异，权限也完全一致：本应用不解析飞牛网关注入的
// 任何身份信息，两条通道上的会话都必须先用自己的账号密码登录（见 gateway.go）。
func (s *Server) Router(assets fs.FS) http.Handler {
	s.assets = assets

	r := chi.NewRouter()
	r.Use(middleware.RequestID)
	r.Use(middleware.Recoverer)
	r.Use(s.accessLog)
	r.Use(securityHeaders)
	// 端口通道上一律删掉网关注入的那几个身份头：官方没承诺网关会剥离客户端伪造的同名头，
	// 这层删头让「在端口上伪造管理员」从结构上不可能（见 stripUntrustedIdentityHeaders）。
	r.Use(s.stripUntrustedIdentityHeaders)

	apiRouter := chi.NewRouter()
	s.mountAPI(apiRouter)
	r.Mount("/api/v1", apiRouter)
	r.Mount(GatewayPrefix+"/api/v1", apiRouter)

	r.Handle("/*", s.spaHandler())
	r.Handle(GatewayPrefix+"/*", s.spaHandler())
	return r
}

// mountAPI 注册 REST 路由（挂载位置由调用方决定，可挂多个前缀）。
func (s *Server) mountAPI(r chi.Router) {
	// 无需登录
	r.Get("/auth/state", s.handleAuthState)
	r.Post("/auth/setup", s.handleAuthSetup)
	r.Post("/auth/login", s.handleLogin)
	// 二次验证登录的第二步：凭登录挑战提交动态口令（同样无需登录，因为此时还没有会话）
	r.Post("/auth/login/totp", s.handleLoginTOTP)
	// 应急登录：用安全码进入，所有常规途径都失效时的最后入口
	r.Post("/auth/emergency", s.handleEmergencyLogin)
	// 用飞牛身份换会话：登录页那个「以飞牛账号 XXX 登录」按钮走这里。
	// 允许匿名调用是因为此刻还没有会话，但它要求请求确实带着可核验的飞牛身份（见处理器注释）。
	r.Post("/auth/gateway-login", s.handleGatewayLogin)

	// 需要登录
	r.Group(func(r chi.Router) {
		r.Use(s.requireAuth)

		r.Get("/auth/me", s.handleMe)
		// 开源许可：GPL 全文与第三方组件清单。内容取自二进制内嵌的文本，
		// 不读磁盘、不依赖网络；登录后即可查看，不需要额外权限。
		r.Get("/about/licenses", s.handleLicenses)
		r.Post("/auth/logout", s.handleLogout)
		// 步进验证：敏感操作前的二次验证（只在开关打开、且会话来自飞牛免密身份时才需要）
		r.Post("/auth/step-up", s.handleStepUp)
		r.Post("/auth/password", s.handleChangePassword)
		// 二次验证：管理「自己的」账号，因此只要求登录、不额外要求 user.manage
		r.Get("/auth/totp", s.handleTOTPStatus)
		r.Post("/auth/totp/setup", s.handleTOTPSetup)
		r.Post("/auth/totp/enable", s.handleTOTPEnable)
		r.Post("/auth/totp/disable", s.handleTOTPDisable)
		// 受信任设备（勾选「信任本设备」后登记，可在此查看与撤销）
		r.Get("/auth/trusted-devices", s.handleListTrustedDevices)
		r.Delete("/auth/trusted-devices", s.handleRevokeAllTrustedDevices)
		r.Delete("/auth/trusted-devices/{id}", s.handleRevokeTrustedDevice)
		// 应急安全码：属于实例级凭据，只有管理员能查看状态与重新生成
		r.With(s.requirePerm(model.PermUserManage)).Get("/auth/security-code", s.handleSecurityCodeState)
		r.With(s.requirePerm(model.PermUserManage)).Post("/auth/security-code", s.handleIssueSecurityCode)

		// 只读诊断：这次请求走的哪条通道、网关注入了哪些身份头。
		// 接入飞牛账号登录之前，先用它把「头到底有没有、伪造的头到不到得了应用」问清楚（见处理器注释）。
		r.With(s.requirePerm(model.PermUserManage)).Get("/auth/gateway-probe", s.handleGatewayProbe)

		r.Get("/overview", s.handleOverview)
		// 网络拓扑（只读）：以本机为中心，含内网设备、隧道设备与对端 NAS。
		r.Get("/topology", s.handleTopology)
		// 设备类型：图上那台设备是什么（按 IP 记），清单与设置各一个接口
		r.Get("/device-kinds", s.handleDeviceKinds)
		// 内网资产台账：把邻居表观测沉淀下来，看「家里长期有哪些设备」
		r.Get("/assets", s.handleAssets)
		r.With(s.requirePerm(model.PermIfaceWrite)).Post("/assets/known", s.handleMarkAsset)
		r.With(s.requirePerm(model.PermIfaceWrite)).Post("/device-kind", s.handleSetDeviceKind)
		r.Get("/health", s.handleHealth)

		// NAS 系统网络自检与修复（只处理本应用造成的残留，不触碰系统设置）
		r.Get("/system/network", s.handleNetworkCheck)
		r.With(s.requirePerm(model.PermIfaceWrite)).Post("/system/network/repair", s.handleNetworkRepair)
		// 总览上的「停止 / 启动 / 重启」：作用对象是本应用在这台 NAS 上的全部连接，
		// 与 /system/network/* 同属系统级操作，权限点也用 iface.write。
		r.With(s.requirePerm(model.PermIfaceWrite)).Post("/system/wireguard/{action}", s.handleWgControl)
		r.With(s.requirePerm(model.PermIfaceWrite)).Post("/system/network/cleanup", s.handleNetworkCleanup)
		// 清理「不是本应用创建的」WireGuard 网卡（疑似历史残留，需二次确认）
		r.With(s.requirePerm(model.PermIfaceWrite)).Post("/system/network/foreign-interface/delete", s.handleDeleteForeignInterface)

		// 多 NAS 互联（站点到站点）：一端生成邀请、另一端导入即配对。
		// 生成即在本端建好连接与对端条目（隧道地址/端口走既有的自动分配），
		// 两端的准入地址与通行范围都由同一份数据推导，免得两头手工填错一条就「不通」。
		r.With(s.requirePerm(model.PermIfaceWrite)).Post("/interconnect", s.handleCreateInterconnect)
		r.With(s.requirePerm(model.PermIfaceWrite)).Post("/interconnect/import", s.handleImportInterconnect)
		// 导入前的预检（只读）：导入会一次建好连接与对端条目、并写若干策略路由，
		// 用户在确认之前必须先看到「建什么、用哪个地址、哪些流量会进隧道」。
		r.With(s.requirePerm(model.PermIfaceWrite)).Post("/interconnect/import/preview", s.handlePreviewInterconnect)
		// 再次查看已生成的邀请：内容含对端私钥与口令，按「查看密钥」同级校验（并写审计）。
		r.With(s.requirePerm(model.PermKeyReveal)).Get("/interconnect/invite/{id}", s.handleInterconnectInvite)

		// 配置漂移巡检：状态与「此刻的判定」只读；改计划与立即巡检要写权限。
		// 判定在服务层只有一份实现（界面与定期报告读同一个函数），执行在代理进程 ——
		// 这个接口只取结论，不自己判（详见 service.InspectChecks 的说明）。
		r.Get("/system/inspect", s.handleInspectStatus)
		r.Get("/system/inspect/checks", s.handleInspectChecks)
		r.With(s.requirePerm(model.PermIfaceWrite)).Put("/system/inspect", s.handleSaveInspectPlan)
		r.With(s.requirePerm(model.PermIfaceWrite)).Post("/system/inspect/run", s.handleRunInspect)

		// 事件通知：状态查询（含最近一次发送结果）与测试发送
		r.Get("/system/notify", s.handleNotifyStatus)
		r.With(s.requirePerm(model.PermUserManage)).Post("/system/notify/test", s.handleNotifyTest)

		// 接口
		r.Get("/interfaces", s.handleListInterfaces)
		r.With(s.requirePerm(model.PermIfaceWrite)).Post("/interfaces", s.handleCreateInterface)
		r.Get("/interfaces/{id}", s.handleGetInterface)
		r.With(s.requirePerm(model.PermIfaceWrite)).Patch("/interfaces/{id}", s.handleUpdateInterface)
		r.With(s.requirePerm(model.PermIfaceWrite)).Delete("/interfaces/{id}", s.handleDeleteInterface)
		r.With(s.requirePerm(model.PermIfaceWrite)).Post("/interfaces/{id}/toggle", s.handleToggleInterface)
		// 一键切换「允许设备访问家里内网」（不必进编辑表单）
		r.With(s.requirePerm(model.PermIfaceWrite)).Post("/interfaces/{id}/lan-access", s.handleSetLanAccess)
		// 一键切换「设备间隔离」
		r.With(s.requirePerm(model.PermIfaceWrite)).Post("/interfaces/{id}/isolate", s.handleSetPeerIsolation)
		r.With(s.requirePerm(model.PermIfaceWrite)).Post("/interfaces/{id}/apply", s.handleApplyInterface)
		r.With(s.requirePerm(model.PermKeyReveal)).Post("/interfaces/{id}/reveal-key", s.handleRevealInterfaceKey)
		r.With(s.requirePerm(model.PermIfaceWrite)).Post("/interfaces/{id}/rotate-key", s.handleRotateInterfaceKey)
		r.Get("/interfaces/{id}/conf", s.handleInterfaceConf)
		r.Get("/interfaces/{id}/peers", s.handleInterfacePeers)

		// 节点
		r.Get("/peers", s.handleListPeers)
		r.With(s.requirePerm(model.PermPeerWrite)).Post("/peers", s.handleCreatePeer)
		r.With(s.requirePerm(model.PermPeerWrite)).Post("/peers/batch", s.handleBatchPeers)
		r.With(s.requirePerm(model.PermPeerWrite)).Post("/peers/import", s.handleImportPeers)
		r.Get("/peers/{id}", s.handleGetPeer)
		r.With(s.requirePerm(model.PermPeerWrite)).Patch("/peers/{id}", s.handleUpdatePeer)
		r.With(s.requirePerm(model.PermPeerWrite)).Delete("/peers/{id}", s.handleDeletePeer)
		r.Get("/peers/{id}/config", s.handlePeerConfig)
		r.With(s.requirePerm(model.PermKeyReveal)).Get("/peers/{id}/secrets", s.handlePeerSecrets)
		r.Get("/peers/{id}/history", s.handlePeerHistory)

		// 密钥
		r.With(s.requirePerm(model.PermPeerWrite)).Post("/keys/pair", s.handleKeyPair)
		r.With(s.requirePerm(model.PermPeerWrite)).Post("/keys/psk", s.handleKeyPSK)

		// 配置导入导出与备份
		r.Post("/config/import", s.handleImportConfig)
		r.Get("/config/export", s.handleExportAll)
		r.Get("/config/export/{id}", s.handleExportInterface)
		r.Get("/backups", s.handleListBackups)
		r.With(s.requirePerm(model.PermBackupRestore)).Post("/backups", s.handleCreateBackup)
		r.With(s.requirePerm(model.PermBackupRestore)).Post("/backups/import", s.handleImportBackup)
		r.With(s.requirePerm(model.PermBackupRestore)).Get("/backups/{id}/download", s.handleDownloadBackup)
		r.With(s.requirePerm(model.PermBackupRestore)).Delete("/backups/{id}", s.handleDeleteBackup)
		r.With(s.requirePerm(model.PermBackupRestore)).Post("/backups/{id}/restore", s.handleRestoreBackup)

		// 计划备份：定时把备份写到用户授权的共享文件夹（在应用自己的数据目录之外）。
		//
		// 路径特意不用 /backups/plan：与 /backups/{id} 共处一棵路由树，
		// 静态段虽然优先匹配，但少一层「谁赢」的推理，出错的可能就少一分。
		// 全部要求备份还原权限：它能读取外部副本并覆盖整机配置，比「看备份列表」敏感得多。
		r.With(s.requirePerm(model.PermBackupRestore)).Get("/backup-plan", s.handleBackupPlanStatus)
		r.With(s.requirePerm(model.PermBackupRestore)).Put("/backup-plan", s.handleSaveBackupPlan)
		r.With(s.requirePerm(model.PermBackupRestore)).Post("/backup-plan/run", s.handleRunBackupPlan)
		r.With(s.requirePerm(model.PermBackupRestore)).Get("/backup-plan/download", s.handleDownloadPlanFile)
		r.With(s.requirePerm(model.PermBackupRestore)).Post("/backup-plan/restore", s.handleRestorePlanFile)

		// 配置快照与一键回滚：关键改动前自动留档，可看差异、可整体回滚。
		// 查看类接口对所有登录用户开放（与备份列表一致）；
		// 留档/回滚/删除会改动线上配置，需要备份还原权限。
		r.Get("/snapshots", s.handleListSnapshots)
		r.With(s.requirePerm(model.PermBackupRestore)).Post("/snapshots", s.handleCreateSnapshot)
		r.Get("/snapshots/{id}/diff", s.handleSnapshotDiff)
		r.With(s.requirePerm(model.PermBackupRestore)).Post("/snapshots/{id}/rollback", s.handleRollbackSnapshot)
		r.With(s.requirePerm(model.PermBackupRestore)).Delete("/snapshots/{id}", s.handleDeleteSnapshot)

		// 内网域名解析（设备用主机名访问家里设备）
		r.Get("/dns/records", s.handleListDNSRecords)
		r.With(s.requirePerm(model.PermIfaceWrite)).Post("/dns/records", s.handleCreateDNSRecord)
		r.With(s.requirePerm(model.PermIfaceWrite)).Patch("/dns/records/{id}", s.handleUpdateDNSRecord)
		r.With(s.requirePerm(model.PermIfaceWrite)).Delete("/dns/records/{id}", s.handleDeleteDNSRecord)

		// 审计与日志
		r.Get("/audit", s.handleListAudit)
		r.Get("/audit/verify", s.handleVerifyAudit)
		r.Get("/logs", s.handleListLogs)

		// 流量报表：查看对所有登录用户开放（和日志、审计一致）；
		// 改保留天数会改变数据留存策略并影响磁盘占用，按系统设置对待。
		r.Get("/traffic/report", s.handleTrafficReport)
		r.Get("/traffic/export", s.handleTrafficExport)
		r.With(s.requirePerm(model.PermUserManage)).Put("/traffic/retention", s.handleSetTrafficRetention)

		// 设置
		r.Get("/settings", s.handleGetSettings)
		r.With(s.requirePerm(model.PermUserManage)).Put("/settings", s.handleUpdateSettings)
		r.With(s.requirePerm(model.PermIfaceWrite)).Post("/system/reconcile", s.handleReconcile)

		// 用户
		r.With(s.requirePerm(model.PermUserManage)).Get("/users", s.handleListUsers)
		r.With(s.requirePerm(model.PermUserManage)).Post("/users", s.handleCreateUser)
		r.With(s.requirePerm(model.PermUserManage)).Patch("/users/{id}", s.handleUpdateUser)
		r.With(s.requirePerm(model.PermUserManage)).Delete("/users/{id}", s.handleDeleteUser)
		// 管理员重置某账号的二次验证（用户把自己锁在门外时的正规救法）
		r.With(s.requirePerm(model.PermUserManage)).Post("/users/{id}/totp/reset", s.handleResetUserTOTP)
		// 管理员为某账号开启二次验证：账号主人自己操作不熟时的正规做法。
		r.With(s.requirePerm(model.PermUserManage)).Post("/users/{id}/totp/setup", s.handleAdminUserTOTPSetup)
		r.With(s.requirePerm(model.PermUserManage)).Post("/users/{id}/totp/enable", s.handleAdminUserTOTPEnable)

		// 实时推送
		r.Get("/ws", s.handleWS)
	})
}

// accessLog 记录访问日志（不记录敏感路径的响应体）。
func (s *Server) accessLog(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") ||
			strings.HasPrefix(r.URL.Path, GatewayPrefix+"/api/") {
			start := time.Now()
			ww := middleware.NewWrapResponseWriter(w, r.ProtoMajor)
			next.ServeHTTP(ww, r)
			s.log.Debug("http",
				"method", r.Method, "path", r.URL.Path, "status", ww.Status(),
				"ms", time.Since(start).Milliseconds(), "ip", clientIP(r))
			return
		}
		next.ServeHTTP(w, r)
	})
}

// securityHeaders 收紧浏览器侧安全策略。
//
// 注意：刻意不发送 X-Frame-Options，也不设置 CSP 的 frame-ancestors。
// fnOS 桌面把应用以 iframe 形式嵌入，而桌面端口（如 5666）与本应用端口（34567）
// 属于不同源，SAMEORIGIN 会导致桌面窗口内白屏。本应用仅监听局域网并强制登录，
// 因此接受被同主机页面嵌入的取舍。
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "same-origin")
		h.Set("Content-Security-Policy",
			"default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "+
				"script-src 'self'; connect-src 'self' ws: wss:; font-src 'self' data:")
		next.ServeHTTP(w, r)
	})
}

// spaHandler 托管前端单页应用，未命中的路径回退到 index.html。
//
// 同时服务两种入口：端口下的 /... 与网关下的 /app/fn-wireguard/...。
// 前端用相对 base 加载资源（vite base: './'），因此在网关下浏览器会请求
// /app/fn-wireguard/assets/xxx.js —— 这里先剥掉前缀再查资源。
func (s *Server) spaHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 网关入口不带末尾斜杠时必须补上：否则浏览器会把相对资源解析到
		// /assets/... （站根），在网关下那条路径并不属于本应用。
		if r.URL.Path == GatewayPrefix {
			http.Redirect(w, r, GatewayPrefix+"/", http.StatusTemporaryRedirect)
			return
		}
		rel := strings.TrimPrefix(r.URL.Path, GatewayPrefix)
		if strings.HasPrefix(rel, "/api/") {
			writeErr(w, http.StatusNotFound, "接口不存在")
			return
		}
		if s.assets == nil {
			http.NotFound(w, r)
			return
		}
		p := path.Clean(strings.TrimPrefix(rel, "/"))
		if p == "." || p == "/" {
			p = "index.html"
		}
		if _, err := fs.Stat(s.assets, p); err != nil {
			p = "index.html"
		}
		if p != "index.html" && strings.HasPrefix(p, "assets/") {
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		} else {
			w.Header().Set("Cache-Control", "no-cache")
		}
		http.ServeFileFS(w, r, s.assets, p)
	})
}
