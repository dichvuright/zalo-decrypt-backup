import * as React from "react";
import { Check, Copy, X } from "lucide-react";
import { Button, type ButtonProps } from "@/components/ui/button";
import { cn, copyToClipboard } from "@/lib/utils";

let lastGlobalCopyAnnouncement = "";

export interface CopyButtonProps extends Omit<ButtonProps, "onClick" | "children"> {
  value: string;
  label?: string;
  copiedLabel?: string;
  ariaLabel?: string;
  showText?: boolean;
  onCopied?: () => void;
}

export function CopyButton({
  value,
  label = "Sao chép",
  copiedLabel = "Đã chép",
  ariaLabel,
  showText = true,
  variant = "outline",
  size = "sm",
  className,
  onCopied,
  ...props
}: CopyButtonProps) {
  const [state, setState] = React.useState<"idle" | "copied" | "failed">("idle");
  const [announcement, setAnnouncement] = React.useState("");
  const timerRef = React.useRef<number | null>(null);

  React.useEffect(() => {
    return () => {
      if (timerRef.current !== null) window.clearTimeout(timerRef.current);
    };
  }, []);

  const handleCopy = async () => {
    if (!value) return;
    if (timerRef.current !== null) window.clearTimeout(timerRef.current);

    const ok = await copyToClipboard(value);
    setState(ok ? "copied" : "failed");

    let msg = ok ? copiedLabel : "Sao chép thất bại";
    if (msg === lastGlobalCopyAnnouncement) msg += "\u00A0";
    lastGlobalCopyAnnouncement = msg;
    setAnnouncement(msg);

    if (ok) onCopied?.();

    timerRef.current = window.setTimeout(() => {
      setState("idle");
      setAnnouncement("");
    }, 1800);
  };

  const buttonText = state === "copied" ? copiedLabel : state === "failed" ? "Lỗi chép" : label;

  return (
    <span className="inline-flex items-center shrink-0">
      <Button
        type="button"
        variant={variant}
        size={size}
        onClick={handleCopy}
        aria-label={showText ? undefined : ariaLabel || label}
        disabled={!value}
        className={cn("gap-1.5", className)}
        {...props}
      >
        {state === "copied" ? (
          <Check className="size-3.5" aria-hidden="true" />
        ) : state === "failed" ? (
          <X className="size-3.5" aria-hidden="true" />
        ) : (
          <Copy className="size-3.5" aria-hidden="true" />
        )}
        {showText ? <span>{buttonText}</span> : null}
      </Button>
      <span className="sr-only-live" role="status">
        {announcement}
      </span>
    </span>
  );
}
