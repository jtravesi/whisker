import { useRef, useState } from "react";

import { Icon } from "../../components/icons.tsx";
import { Button, cx } from "../../components/ui.tsx";
import s from "./scans.module.css";

/** Where a file is dropped, or chosen with a button (design: ScanNew). */
export function DropZone({
  title,
  hint,
  onPick,
  onFile,
}: {
  title: string;
  hint: string;
  /** Opens the file picker, which the caller has: it also replaces files. */
  onPick: () => void;
  onFile: (file: File) => void;
}) {
  const [dragging, setDragging] = useState(false);
  return (
    <div
      className={cx(s.drop, dragging && s.dropActive)}
      onDragOver={(e) => {
        e.preventDefault();
        setDragging(true);
      }}
      onDragLeave={() => setDragging(false)}
      onDrop={(e) => {
        e.preventDefault();
        setDragging(false);
        const file = e.dataTransfer.files[0];
        if (file) onFile(file);
      }}
    >
      <span className={s.dropIcon}>
        <Icon name="upload" size={20} />
      </span>
      <span className={s.dropTitle}>{title}</span>
      <span className={s.dropHint}>{hint}</span>
      <Button variant="secondary" icon="file" onClick={onPick}>
        Choose file
      </Button>
    </div>
  );
}

/** The hidden input of a file picker, and what opens it. */
export function useFilePicker(label: string, accept: string, onFile: (file: File) => void) {
  const input = useRef<HTMLInputElement>(null);
  const element = (
    <input
      ref={input}
      type="file"
      accept={accept}
      hidden
      aria-label={label}
      onChange={(e) => {
        const file = e.target.files?.[0];
        e.target.value = "";
        if (file) onFile(file);
      }}
    />
  );
  return { element, pick: () => input.current?.click() };
}
