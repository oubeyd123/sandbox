import Icon from "./Icon.jsx";

const ACTIONS = {
  added: ["created", "created", "Created"],
  removed: ["deleted", "deleted", "Deleted"],
  renamed: ["edit", "edit", "Renamed"],
  modified: ["edit", "edit", "Modified"],
};

export default function FileAction({ action }) {
  const [style, icon, label] = ACTIONS[action] || ["edit", "warn", action];
  return <span className={`act ${style}`} title={label}><Icon name={icon} size={13} title={label} /></span>;
}
