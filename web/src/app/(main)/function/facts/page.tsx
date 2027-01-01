"use client";

// 旧路由 /function/facts（V9-UI5）：任务小结旧页已废弃，统一回到现在的
// 「项目与任务」总页面；保留旧书签可用，按 task_id 定位到具体任务。
// 静态导出没有服务端 redirect，所以走 router.replace。

import * as React from "react";

import { useRouter } from "next/navigation";

export default function FactsPage() {
  const router = useRouter();

  React.useEffect(() => {
    const taskId = new URLSearchParams(window.location.search).get("task_id");
    router.replace(taskId ? `/function/projects?task=${encodeURIComponent(taskId)}` : "/function/projects");
  }, [router]);

  return null;
}
