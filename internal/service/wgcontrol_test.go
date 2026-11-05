// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 小柿子 <newxsz@163.com>

package service_test

import (
	"context"
	"testing"

	"fnwg/internal/model"
	"fnwg/internal/service"
)

// TestAllInterfacesStartStopRestart 覆盖总览上的「启动全部 / 停止全部 / 重启连接」。
//
// 三个动作都是「作用到整台 NAS 上的全部连接」，一旦行为错了就是全家设备一起掉线，
// 所以这里断言的不只是返回值，还包括几条界面无法表达、但用户会真实依赖的性质：
//   - 停止只改期望态，配置与设备一条都不删（随时能再启动）；
//   - 重复点同一个按钮不报错（用户肯定会连点）；
//   - 全部停用时点「重启」要给可执行的错误，而不是「成功但什么都没做」；
//   - 重启是「删除后按期望态重建」：连续两次都成功，说明第一次确实把网卡建回来了
//     （后端会拒绝删除非本应用创建的网卡，删了没重建的话第二次必然落空）。
func TestAllInterfacesStartStopRestart(t *testing.T) {
	svc, _ := newTestEnv(t)
	ctx := context.Background()
	actor := service.Actor{Username: "tester", SrcIP: "127.0.0.1"}

	for _, spec := range []struct{ name, addr string }{
		{"wg0", "10.10.0.1/24"},
		{"wg1", "10.11.0.1/24"},
	} {
		if _, err := svc.CreateInterface(ctx, service.CreateInterfaceInput{
			Name: spec.name, Addresses: []string{spec.addr},
			Enabled: boolPtr(true), Autostart: boolPtr(true),
		}, actor); err != nil {
			t.Fatal(err)
		}
	}

	// 停止全部：期望态置为「不工作」，连接本身还在。
	n, err := svc.SetAllInterfacesEnabled(ctx, false, actor)
	if err != nil || n != 2 {
		t.Fatalf("停止全部应影响 2 条连接，实际 %d / %v", n, err)
	}
	for _, it := range listIfaces(t, svc) {
		if it.Enabled {
			t.Fatalf("停止后「%s」仍是启用状态", it.Name)
		}
	}

	// 再点一次：没有需要改的，也不该报错。
	if n, err := svc.SetAllInterfacesEnabled(ctx, false, actor); err != nil || n != 0 {
		t.Fatalf("重复停止应是无操作，实际 %d / %v", n, err)
	}

	// 全部停用时重启：必须给出可执行的错误，不能静默成功。
	if _, err := svc.RestartAllInterfaces(ctx, actor); err == nil {
		t.Fatal("全部连接已停止时「重启」应当报错，而不是假装成功")
	}

	// 启动全部：顺带恢复「开机自启」，否则 NAS 重启后又变回停用，用户会以为按钮没生效。
	if n, err := svc.SetAllInterfacesEnabled(ctx, true, actor); err != nil || n != 2 {
		t.Fatalf("启动全部应影响 2 条连接，实际 %d / %v", n, err)
	}
	for _, it := range listIfaces(t, svc) {
		if !it.Enabled || !it.Autostart {
			t.Fatalf("启动后「%s」应为启用且开机自启，实际 enabled=%v autostart=%v",
				it.Name, it.Enabled, it.Autostart)
		}
	}

	// 连续两次重启都必须成功：第二次能删掉说明第一次重建过。
	for round := 1; round <= 2; round++ {
		names, err := svc.RestartAllInterfaces(ctx, actor)
		if err != nil {
			t.Fatalf("第 %d 次重启失败: %v", round, err)
		}
		if len(names) != 2 {
			t.Fatalf("第 %d 次重启应覆盖 2 条连接，实际 %v", round, names)
		}
	}
}

// listIfaces 读一遍连接列表（用例里都只有少量连接，直接全量读）。
func listIfaces(t *testing.T, svc *service.Service) []model.Interface {
	t.Helper()
	list, err := svc.ListInterfaces(context.Background())
	if err != nil {
		t.Fatalf("读取连接列表失败: %v", err)
	}
	return list
}
