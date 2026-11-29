import { useEffect, useMemo, useRef, useState } from "react";
import type { Cluster } from "../api";
import { Icon, SourceIcon } from "../icons";
import { useClusterSelection } from "../model";

const SEARCH_FROM = 9; // clusters: show the filter box from this many

/** Which clusters Overview and Changes show: one button (right of the top bar) that sums up the selection
 *  and opens a popover — All / per stage / per tenant shortcuts and the clusters grouped by stage.
 *  `clusters` come in stage order. The selection lives in ?clusters=. */
export function ClusterPicker({ clusters }: { clusters: Cluster[] }) {
  const sel = useClusterSelection(clusters);
  const [open, setOpen] = useState(false);
  const [q, setQ] = useState("");
  const box = useRef<HTMLDivElement>(null);

  const stages = useMemo(() => {
    const out: { stage: string; names: string[] }[] = [];
    for (const c of clusters) {
      const g = out.find((s) => s.stage === c.stage);
      if (g) g.names.push(c.name); else out.push({ stage: c.stage, names: [c.name] });
    }
    return out;
  }, [clusters]);
  const tenants = useMemo(() => [...new Set(clusters.map((c) => c.tenant))].sort(), [clusters]);
  const kinds = useMemo(() => {
    const k8s = clusters.filter((c) => c.kind !== "host").map((c) => c.name);
    const hosts = clusters.filter((c) => c.kind === "host").map((c) => c.name);
    return k8s.length && hosts.length ? { k8s, hosts } : null; // the shortcuts only when there are both
  }, [clusters]);

  const chosen = new Set(sel.selected);
  const same = (names: string[]) => names.length === chosen.size && names.every((n) => chosen.has(n));
  const activeStage = sel.isAll ? null : stages.find((s) => same(s.names))?.stage ?? null;
  const activeTenant = sel.isAll || activeStage ? null : tenants.find((t) => same(clusters.filter((c) => c.tenant === t).map((c) => c.name))) ?? null;
  const activeKind = !kinds || sel.isAll ? null // may light up together with a tenant (all of DevOps = all hosts)
    : same(kinds.k8s) ? "k8s" : same(kinds.hosts) ? "hosts" : null;
  const custom = !sel.isAll && !activeStage;
  const n = sel.selected.length;
  const plural = (k: number, word: string) => `${k} ${word}${k === 1 ? "" : "s"}`;
  // "3 clusters · 5 hosts" when there are both kinds, so the button says what it covers.
  const counted = (names: string[]) => {
    const hosts = names.filter((x) => clusters.find((c) => c.name === x)?.kind === "host").length;
    return hosts === 0 ? plural(names.length, "cluster") : names.length === hosts ? plural(hosts, "host")
      : `${plural(names.length - hosts, "cluster")} · ${plural(hosts, "host")}`;
  };
  const label = sel.isAll ? counted(clusters.map((c) => c.name))
    : n === 1 ? sel.selected[0]
    : activeStage ? `${activeStage[0].toUpperCase()}${activeStage.slice(1)} · ${counted(sel.selected)}`
    : activeTenant ? `Tenant ${activeTenant} · ${counted(sel.selected)}`
    : activeKind ? counted(sel.selected)
    : `${n} of ${clusters.length} selected`;
  const oneKind = n === 1 ? clusters.find((c) => c.name === sel.selected[0])?.kind : activeKind === "hosts" ? "host" : activeKind === "k8s" ? "cluster" : undefined;

  // Close on a click outside or Escape.
  useEffect(() => {
    if (!open) return;
    const onDown = (e: MouseEvent) => { if (box.current && !box.current.contains(e.target as Node)) setOpen(false); };
    const onKey = (e: KeyboardEvent) => { if (e.key === "Escape") setOpen(false); };
    document.addEventListener("mousedown", onDown);
    document.addEventListener("keydown", onKey);
    return () => { document.removeEventListener("mousedown", onDown); document.removeEventListener("keydown", onKey); };
  }, [open]);

  const needle = q.trim().toLowerCase();
  const visible = (name: string) => !needle || name.toLowerCase().includes(needle);

  return (
    <div className="topbar picker" role="group" aria-label="Clusters shown">
      <div className="pick" ref={box}>
        <button className={`pick-btn${custom ? " custom" : ""}`} aria-haspopup="dialog" aria-expanded={open} onClick={() => setOpen((o) => !o)}
          aria-label={`Clusters: ${label}`} title={sel.selected.join(", ")}>
          {oneKind ? <SourceIcon kind={oneKind} /> : <Icon.clusters />}
          <span className="pick-label">{label}</span>
          <Icon.chevron />
        </button>
        {open && (
          <div className="pick-pop" role="dialog" aria-label="Choose clusters">
            {clusters.length >= SEARCH_FROM && (
              <label className="pick-search">
                <Icon.search />
                <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Filter clusters…" aria-label="Filter clusters" autoFocus />
              </label>
            )}
            {stages.length > 1 && (
              <div className="pick-quick" role="group" aria-label="Shortcuts">
                <button className={`chip small${sel.isAll ? " on" : ""}`} aria-pressed={sel.isAll} onClick={() => sel.set([])}>All</button>
                {stages.map((s) => (
                  <button key={s.stage} className={`chip small cap${activeStage === s.stage ? " on" : ""}`} aria-pressed={activeStage === s.stage}
                    onClick={() => sel.set(s.names)}>{s.stage}</button>
                ))}
              </div>
            )}
            {kinds && (
              <div className="pick-tenants">
                <span className="pick-h">Kind</span>
                <button className={`chip small${activeKind === "k8s" ? " on" : ""}`} aria-pressed={activeKind === "k8s"}
                  onClick={() => sel.set(kinds.k8s)}><SourceIcon kind="cluster" />Clusters</button>
                <button className={`chip small${activeKind === "hosts" ? " on" : ""}`} aria-pressed={activeKind === "hosts"}
                  onClick={() => sel.set(kinds.hosts)}><SourceIcon kind="host" />Hosts</button>
              </div>
            )}
            {tenants.length > 1 && (
              <div className="pick-tenants">
                <span className="pick-h">Tenant</span>
                {tenants.map((t) => (
                  <button key={t} className={`chip small${activeTenant === t ? " on" : ""}`} aria-pressed={activeTenant === t}
                    onClick={() => sel.set(clusters.filter((c) => c.tenant === t).map((c) => c.name))}>{t}</button>
                ))}
              </div>
            )}
            <div className="pick-list">
              {stages.map((s) => {
                const names = s.names.filter(visible);
                if (names.length === 0) return null;
                return (
                  <div key={s.stage} className="pick-group">
                    <button className="pick-h pick-stage" onClick={() => sel.set(s.names)} title={`Only ${s.stage}`}>{s.stage}</button>
                    {names.map((name) => {
                      const c = clusters.find((x) => x.name === name)!;
                      const on = chosen.has(name);
                      const last = on && n === 1;
                      return (
                        <label key={name} className={`pick-row${last ? " last" : ""}`} title={last ? "At least one cluster stays selected" : undefined}>
                          <input type="checkbox" checked={on} disabled={last} onChange={() => sel.toggle(name)} />
                          <span className="pick-name"><SourceIcon kind={c.kind} />{name}</span>
                          {tenants.length > 1 && <span className="pick-tenant">{c.tenant}</span>}
                        </label>
                      );
                    })}
                  </div>
                );
              })}
            </div>
            <div className="pick-foot">
              <span className="muted">{n} of {clusters.length} selected</span>
              <button className="link-btn" onClick={() => sel.set([])} disabled={sel.isAll}>Select all</button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
