// Small line icons, drawn with currentColor so they take the text colour around them.
const PATHS = {
  app: "M4 5h16v14H4z M4 9h16",
  terminal: "M4 5h16v14H4z M7 10l3 2-3 2 M12 15h5",
  gear: "M12 9a3 3 0 1 0 0 6a3 3 0 1 0 0-6z M12 3v3 M12 18v3 M3 12h3 M18 12h3 M5.6 5.6l2.1 2.1 M16.3 16.3l2.1 2.1 M5.6 18.4l2.1-2.1 M16.3 7.7l2.1-2.1",
  folder: "M3 7h6l2 2h10v10H3z",
  globe: "M12 3a9 9 0 1 0 0 18a9 9 0 1 0 0-18z M3 12h18 M12 3c3 3 3 15 0 18 M12 3c-3 3-3 15 0 18",
  shield: "M12 3l8 3v6c0 5-4 8-8 9c-4-1-8-4-8-9V6z",
  code: "M8 8l-4 4 4 4 M16 8l4 4-4 4 M13 6l-2 12",
  network: "M5 12h14 M15 8l4 4-4 4 M9 8L5 12l4 4",
  dns: "M12 3a9 9 0 1 0 0 18a9 9 0 1 0 0-18z M3 12h18 M12 3c3 3 3 15 0 18",
  file: "M6 3h8l4 4v14H6z M14 3v4h4",
  registry: "M4 4h7v7H4z M13 4h7v7h-7z M4 13h7v7H4z M13 13h7v7h-7z",
  inject: "M12 3v12 M8 11l4 4 4-4 M5 21h14",
  plus: "M12 5v14 M5 12h14",
  minus: "M5 12h14",
  fit: "M4 9V4h5 M15 4h5v5 M20 15v5h-5 M9 20H4v-5",
  close: "M6 6l12 12 M18 6L6 18",
  clock: "M12 3a9 9 0 1 0 0 18a9 9 0 1 0 0-18z M12 7v5l3 2",
  created: "M12 5v14 M5 12h14",
  deleted: "M5 12h14",
  edit: "M4 20h4L19 9l-4-4L4 16z",
  alert: "M12 3l10 18H2z M12 10v5 M12 18v.01",
  warn: "M12 3a9 9 0 1 0 0 18a9 9 0 1 0 0-18z M12 8v5 M12 16v.01",
  check: "M12 3a9 9 0 1 0 0 18a9 9 0 1 0 0-18z M8 12l3 3 5-6",
  tick: "M5 12l5 5 9-10",
  upload: "M12 16V4 M7 9l5-5 5 5 M4 16v4h16v-4",
  download: "M12 4v12 M7 11l5 5 5-5 M4 20h16",
  history: "M4 12a8 8 0 1 0 3-6.2 M4 4v4h4 M12 8v4l3 2",
  live: "M3 12h4l3-7 4 14 3-7h4",
  arrow: "M4 12h16 M14 6l6 6-6 6",
  key: "M8 11a4 4 0 1 0 0 8a4 4 0 1 0 0-8z M11 12l9-9 M16 7l3 3",
  mask: "M3 7c6-2 12-2 18 0c0 7-3 11-6 11c-2 0-2-2-3-2s-1 2-3 2c-3 0-6-4-6-11z M7 11h3 M14 11h3",
  chevron: "M9 6l6 6-6 6",
};

export default function Icon({ name, size = 16, title }) {
  return (
    <svg className="icon" width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor"
      strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden={title ? undefined : true}
      role={title ? "img" : undefined}>
      {title && <title>{title}</title>}
      <path d={PATHS[name] || PATHS.app} />
    </svg>
  );
}
