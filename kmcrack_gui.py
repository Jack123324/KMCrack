#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""KMCrack 卡密破解器 —— 图形界面（tkinter）。"""
from __future__ import annotations

import os
import threading
import traceback
from pathlib import Path

import tkinter as tk
from tkinter import filedialog, messagebox, scrolledtext

from kmcrack import run_crack, APP_TITLE


class App:
    def __init__(self, root: tk.Tk):
        self.root = root
        root.title(APP_TITLE)
        root.geometry("860x600")
        root.minsize(760, 520)

        self.var_file = tk.StringVar()
        self.var_out = tk.StringVar()
        self.var_auto = tk.BooleanVar(value=True)
        self.var_aggr = tk.BooleanVar(value=False)
        self.running = False

        top = tk.Frame(root, padx=12, pady=10)
        top.pack(fill="x")

        tk.Label(top, text="目标文件（APK / EXE / DLL）：").grid(row=0, column=0, sticky="w")
        self.ent_file = tk.Entry(top, textvariable=self.var_file, width=72)
        self.ent_file.grid(row=0, column=1, padx=6, sticky="we")
        tk.Button(top, text="选择文件", command=self.browse_file).grid(row=0, column=2)
        top.columnconfigure(1, weight=1)

        tk.Label(top, text="输出目录（留空=目标同目录 kmcrack_out）：").grid(
            row=1, column=0, sticky="w", pady=(8, 0))
        self.ent_out = tk.Entry(top, textvariable=self.var_out, width=72)
        self.ent_out.grid(row=1, column=1, padx=6, pady=(8, 0), sticky="we")
        tk.Button(top, text="选择目录", command=self.browse_out).grid(row=1, column=2, pady=(8, 0))

        opt = tk.Frame(root, padx=12)
        opt.pack(fill="x")
        tk.Checkbutton(opt, text="自动应用补丁（.NET / APK 默认开启；取消则仅分析定位）",
                       variable=self.var_auto).pack(side="left")
        tk.Checkbutton(opt, text="原生 PE 自动分支补丁（激进，启发式）",
                       variable=self.var_aggr).pack(side="left", padx=(18, 0))

        btn = tk.Frame(root, padx=12, pady=8)
        btn.pack(fill="x")
        self.btn_start = tk.Button(btn, text="开始破解", font=("Microsoft YaHei", 12, "bold"),
                                   height=1, width=14, command=self.start)
        self.btn_start.pack(side="left")
        self.lbl_status = tk.Label(btn, text="就绪", anchor="w")
        self.lbl_status.pack(side="left", padx=12)

        self.txt = scrolledtext.ScrolledText(root, height=20, state="disabled",
                                             font=("Consolas", 10), wrap="word")
        self.txt.pack(fill="both", expand=True, padx=12, pady=(0, 10))

    def browse_file(self):
        p = filedialog.askopenfilename(
            title="选择目标文件",
            filetypes=[("支持的目标", "*.apk *.exe *.dll"), ("所有文件", "*.*")])
        if p:
            self.var_file.set(p)

    def browse_out(self):
        p = filedialog.askdirectory(title="选择输出目录")
        if p:
            self.var_out.set(p)

    def log(self, msg: str):
        def _append():
            self.txt.configure(state="normal")
            self.txt.insert("end", msg + "\n")
            self.txt.see("end")
            self.txt.configure(state="disabled")
        try:
            self.root.after(0, _append)
        except Exception:
            pass

    def set_status(self, text: str):
        try:
            self.root.after(0, lambda: self.lbl_status.configure(text=text))
        except Exception:
            pass

    def start(self):
        if self.running:
            return
        target = self.var_file.get().strip().strip('"')
        if not target or not Path(target).is_file():
            messagebox.showwarning("提示", "请先选择存在的目标文件（APK / EXE / DLL）")
            return
        out_dir = self.var_out.get().strip() or None
        auto = bool(self.var_auto.get())
        aggr = bool(self.var_aggr.get())
        self.running = True
        self.btn_start.configure(state="disabled")
        self.txt.configure(state="normal")
        self.txt.delete("1.0", "end")
        self.txt.configure(state="disabled")
        self.set_status("处理中……")
        threading.Thread(target=self._worker, args=(target, out_dir, auto, aggr),
                         daemon=True).start()

    def _worker(self, target, out_dir, auto, aggr):
        try:
            res, report = run_crack(target, out_dir, auto=auto, aggressive=aggr, log=self.log)
            self.log("")
            self.log("=" * 60)
            self.log("结果 : %s" % ("成功，已产出破解文件" if res.ok else "未产出破解文件（详见报告）"))
            self.log("输出 : %s" % (res.output or "-"))
            self.log("报告 : %s" % report)
            if res.warnings:
                self.log("警告 :")
                for w in res.warnings:
                    self.log("  - " + w)
            self.set_status("完成" if res.ok else "完成（未产出破解文件）")
            self.root.after(0, lambda: messagebox.showinfo(
                "完成", "破解文件：\n%s\n\n报告：\n%s" % (res.output or "（无）", report))
                if res.ok else messagebox.showwarning(
                    "完成", "未产出破解文件，请查看日志与报告：\n%s" % report))
        except Exception as e:
            self.log("异常：%s\n%s" % (e, traceback.format_exc()))
            self.set_status("出错")
            self.root.after(0, lambda: messagebox.showerror("出错", str(e)))
        finally:
            self.running = False
            try:
                self.root.after(0, lambda: self.btn_start.configure(state="normal"))
            except Exception:
                pass


def launch_gui():
    root = tk.Tk()
    App(root)
    root.mainloop()


if __name__ == "__main__":
    launch_gui()
