import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { newWithAncestors, processIcon } from "../events.js";
import Icon from "./Icon.jsx";

const W = 210; // node width
const H = 48; // node height
const GAP_X = 56;
const GAP_Y = 14;
const BADGES = [
  ["net", "network", "connections"],
  ["dns", "dns", "DNS queries"],
  ["file", "file", "file changes"],
  ["reg", "registry", "registry changes"],
  ["inject", "inject", "code injections"],
];

// Left-to-right tree: each leaf gets its own row, each parent sits beside the middle of its children.
function layout(roots, visible, collapsed) {
  const pos = new Map();
  let row = 0;
  let depthMax = 0;
  const place = (node, depth) => {
    depthMax = Math.max(depthMax, depth);
    const kids = collapsed.has(node.key) ? [] : node.children.filter((c) => visible.has(c.key));
    if (!kids.length) {
      pos.set(node.key, { x: depth * (W + GAP_X), y: row * (H + GAP_Y) });
      row += 1;
      return;
    }
    kids.forEach((kid) => place(kid, depth + 1));
    const first = pos.get(kids[0].key).y;
    const last = pos.get(kids[kids.length - 1].key).y;
    pos.set(node.key, { x: depth * (W + GAP_X), y: (first + last) / 2 });
  };
  roots.filter((r) => visible.has(r.key)).forEach((r) => place(r, 0));
  return { pos, width: (depthMax + 1) * (W + GAP_X) - GAP_X, height: Math.max(row, 1) * (H + GAP_Y) - GAP_Y };
}

function hiddenBelow(node, visible) {
  let count = 0;
  for (const child of node.children) {
    if (visible.has(child.key)) count += 1 + hiddenBelow(child, visible);
  }
  return count;
}

export default function ProcessGraph({ tree, selected, onSelect, flagged, simple }) {
  const { roots, nodes } = tree;
  const [onlyNew, setOnlyNew] = useState(true);
  const [collapsed, setCollapsed] = useState(() => new Set());
  const [view, setView] = useState({ x: 20, y: 20, k: 1 });
  const box = useRef(null);
  const drag = useRef(null);

  const newKeys = useMemo(() => newWithAncestors(nodes, flagged), [nodes, flagged]);
  const visible = useMemo(
    () => (onlyNew ? newKeys : new Set(nodes.keys())),
    [onlyNew, newKeys, nodes],
  );
  const { pos, width, height } = useMemo(() => layout(roots, visible, collapsed), [roots, visible, collapsed]);

  const fit = useCallback(() => {
    const el = box.current;
    if (!el) return;
    const k = Math.max(0.35, Math.min(1, (el.clientWidth - 40) / width, (el.clientHeight - 40) / height));
    setView({ k, x: Math.max(20, (el.clientWidth - width * k) / 2), y: Math.max(20, (el.clientHeight - height * k) / 2) });
  }, [width, height]);

  // Fit when the filter changes or the first processes arrive; later growth keeps the user's view.
  const shown = pos.size;
  const fittedFor = useRef(null);
  useLayoutEffect(() => {
    const key = `${onlyNew}-${shown > 0}`;
    if (fittedFor.current !== key) {
      fittedFor.current = key;
      fit();
    }
  }, [onlyNew, shown, fit]);

  const zoomAt = useCallback((factor, cx, cy) => {
    setView((v) => {
      const k = Math.min(2, Math.max(0.3, v.k * factor));
      return { k, x: cx - ((cx - v.x) * k) / v.k, y: cy - ((cy - v.y) * k) / v.k };
    });
  }, []);

  useEffect(() => {
    const el = box.current;
    const onWheel = (event) => {
      event.preventDefault();
      const rect = el.getBoundingClientRect();
      zoomAt(event.deltaY < 0 ? 1.15 : 1 / 1.15, event.clientX - rect.left, event.clientY - rect.top);
    };
    el.addEventListener("wheel", onWheel, { passive: false });
    return () => el.removeEventListener("wheel", onWheel);
  }, [zoomAt]);

  const toggle = (key) =>
    setCollapsed((old) => {
      const next = new Set(old);
      next.has(key) ? next.delete(key) : next.add(key);
      return next;
    });

  const hiddenCount = nodes.size - visible.size;
  const edges = [];
  for (const [key, p] of pos) {
    const parent = nodes.get(key).parentKey;
    const pp = parent && pos.get(parent);
    if (!pp) continue;
    const x1 = pp.x + W;
    const y1 = pp.y + H / 2;
    const x2 = p.x;
    const y2 = p.y + H / 2;
    edges.push(
      <path key={key} d={`M${x1} ${y1} C${x1 + GAP_X / 2} ${y1} ${x2 - GAP_X / 2} ${y2} ${x2} ${y2}`}
        className={nodes.get(key).isNew ? "edge new" : "edge"} />,
    );
  }

  return (
    <div className="graph">
      <div className="graph-tools">
        {!simple && (
          <div className="segmented" role="group" aria-label="Which processes">
            <button className={onlyNew ? "on" : ""} onClick={() => setOnlyNew(true)}>New</button>
            <button className={onlyNew ? "" : "on"} onClick={() => setOnlyNew(false)}>All</button>
          </div>
        )}
        {onlyNew && hiddenCount > 0 && <span className="muted small">{hiddenCount} background hidden</span>}
        <span className="spacer" />
        <button className="tool" onClick={() => zoomAt(1.2, box.current.clientWidth / 2, box.current.clientHeight / 2)} title="Zoom in"><Icon name="plus" /></button>
        <button className="tool" onClick={() => zoomAt(1 / 1.2, box.current.clientWidth / 2, box.current.clientHeight / 2)} title="Zoom out"><Icon name="minus" /></button>
        <button className="tool" onClick={fit} title="Fit to view"><Icon name="fit" /></button>
      </div>
      <div
        ref={box}
        className="graph-canvas"
        onPointerDown={(e) => {
          if (e.target.closest(".gnode")) return;
          drag.current = { x: e.clientX, y: e.clientY };
          e.currentTarget.setPointerCapture(e.pointerId);
        }}
        onPointerMove={(e) => {
          if (!drag.current) return;
          const dx = e.clientX - drag.current.x;
          const dy = e.clientY - drag.current.y;
          drag.current = { x: e.clientX, y: e.clientY };
          setView((v) => ({ ...v, x: v.x + dx, y: v.y + dy }));
        }}
        onPointerUp={() => { drag.current = null; }}
        onClick={(e) => { if (!e.target.closest(".gnode")) onSelect(null); }}
      >
        {!pos.size ? (
          <div className="graph-empty">
            <p>No new processes yet.</p>
            {onlyNew && nodes.size > 0 && <button className="link" onClick={() => setOnlyNew(false)}>Show the {nodes.size} running processes</button>}
          </div>
        ) : (
          <div className="graph-layer" style={{ transform: `translate(${view.x}px, ${view.y}px) scale(${view.k})` }}>
            <svg className="edges" width={width} height={height}>{edges}</svg>
            {[...pos].map(([key, p]) => {
              const node = nodes.get(key);
              const folded = collapsed.has(key);
              const below = folded ? hiddenBelow(node, visible) : 0;
              const visibleKids = node.children.some((c) => visible.has(c.key));
              const flag = flagged.get(key);
              const classes = ["gnode", node.isNew && "new", node.ended && "ended", flag && `flag-${flag}`,
                selected === key && "selected"];
              return (
                <div key={key} className={classes.filter(Boolean).join(" ")}
                  style={{ left: p.x, top: p.y, width: W, height: H }}
                  role="button" tabIndex={0}
                  onClick={() => onSelect(key)}
                  onKeyDown={(e) => { if (e.key === "Enter" || e.key === " ") onSelect(key); }}
                  title={node.image || node.name}>
                  <span className={`gicon ${processIcon(node.name)}`}><Icon name={processIcon(node.name)} size={20} /></span>
                  {flag && (
                    <span className={`gflag ${flag}`} title={flag === "high" ? "Matched a high-severity rule" : "Matched a medium-severity rule"}>
                      <Icon name={flag === "high" ? "alert" : "warn"} size={12} />
                    </span>
                  )}
                  <span className="gtext">
                    <span className="gname">{node.name}</span>
                    <span className="gmeta">
                      {node.pid}
                      {node.ended && <span className="gended">ended</span>}
                      {BADGES.map(([k, icon, label]) => node.counts[k] > 0 && (
                        <span key={k} className={`gbadge ${k}`} title={`${node.counts[k]} ${label}`}>
                          <Icon name={icon} size={12} />{node.counts[k]}
                        </span>
                      ))}
                    </span>
                  </span>
                  {visibleKids && (
                    <button className="gfold" title={folded ? "Show children" : "Hide children"}
                      onClick={(e) => { e.stopPropagation(); toggle(key); }}>
                      {folded ? `+${below}` : "−"}
                    </button>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
}
