import { CartesianGrid, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { clock } from "../events.js";

// Categorical slots 1 and 2 of the chart palette, steps for a light surface.
const SERIES = [
  { key: "cpu", label: "CPU", color: "#2a78d6" },
  { key: "ram", label: "RAM", color: "#eb6834" },
];

function Tip({ active, payload, label }) {
  if (!active || !payload?.length) return null;
  return (
    <div className="tip">
      <div className="tip-time">{label}</div>
      {SERIES.map((s) => {
        const row = payload.find((p) => p.dataKey === s.key);
        return (
          <div key={s.key} className="tip-row">
            <span className="key-line" style={{ background: s.color }} />
            <strong>{row ? `${Math.round(row.value)}%` : "–"}</strong>
            <span className="muted">{s.label}</span>
          </div>
        );
      })}
    </div>
  );
}

export default function MetricsChart({ events }) {
  const data = events
    .filter((e) => e.kind === "metrics")
    .slice(-120)
    .map((e) => ({ t: clock(e.ts), cpu: e.data.cpu, ram: e.data.ram }));
  const latest = data[data.length - 1];

  return (
    <>
      <div className="legend">
        {SERIES.map((s) => (
          <span key={s.key}>
            <span className="key-line" style={{ background: s.color }} />
            {s.label} <strong>{latest ? `${Math.round(latest[s.key])}%` : "–"}</strong>
          </span>
        ))}
        <span className="muted small">2 min</span>
      </div>
      {data.length ? (
        <ResponsiveContainer width="100%" height={110}>
          <LineChart data={data} margin={{ top: 8, right: 12, bottom: 0, left: 0 }}>
            <CartesianGrid stroke="#dce1e8" vertical={false} />
            <XAxis dataKey="t" stroke="#dce1e8" tick={{ fill: "#5b6578", fontSize: 11 }}
              interval="preserveStartEnd" minTickGap={48} />
            <YAxis domain={[0, 100]} ticks={[0, 25, 50, 75, 100]} unit="%" width={44}
              stroke="#dce1e8" tick={{ fill: "#5b6578", fontSize: 11 }} />
            <Tooltip content={<Tip />} cursor={{ stroke: "#5b6578", strokeWidth: 1 }}
              isAnimationActive={false} />
            {SERIES.map((s) => (
              <Line key={s.key} dataKey={s.key} name={s.label} stroke={s.color} strokeWidth={2}
                dot={false} activeDot={{ r: 4, strokeWidth: 2, stroke: "#fff" }}
                isAnimationActive={false} />
            ))}
          </LineChart>
        </ResponsiveContainer>
      ) : (
        <p className="empty">No readings yet.</p>
      )}
    </>
  );
}
