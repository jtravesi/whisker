import { cx } from "../../components/ui.tsx";
import { toolLine, TOOLS, type ScanToolInfo } from "./format.ts";
import s from "./scans.module.css";

/** A tool that a scan can run or not (design: ScanNew, Tools). */
export function ToolBox({
  info,
  checked,
  onToggle,
}: {
  info: ScanToolInfo;
  checked: boolean;
  onToggle: (on: boolean) => void;
}) {
  const { name, kind } = TOOLS[info.tool];
  return (
    <label className={cx(s.toolOption, !info.available && s.toolOff)}>
      <input
        type="checkbox"
        checked={checked}
        disabled={!info.available}
        onChange={(e) => onToggle(e.target.checked)}
      />
      <span className={s.toolText}>
        <span className={s.toolName}>
          {name} <span className={s.toolKind}>· {kind.toLowerCase()}</span>
        </span>
        <span className={s.toolLine}>{toolLine(info)}</span>
      </span>
    </label>
  );
}
