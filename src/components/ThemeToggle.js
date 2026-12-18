"use client";
import { useEffect } from "react";

export default function ThemeToggle() {
  useEffect(() => {
    let saved = "light";
    try {
      saved = localStorage.getItem("theme") || "light";
    } catch {}
    document.documentElement.dataset.theme = saved;
  }, []);

  function toggle() {
    const current = document.documentElement.dataset.theme || "light";
    const next = current === "light" ? "dark" : "light";
    document.documentElement.dataset.theme = next;
    try {
      localStorage.setItem("theme", next);
    } catch {}
  }

  return (
    <button className="theme-toggle" onClick={toggle} aria-label="Toggle color theme" />
  );
}