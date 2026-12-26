import * as React from "react";
import { X } from "lucide-react";
import { Button } from "@/components/ui/button";
import { cn } from "@/lib/utils";

export interface ModalDialogProps {
  open: boolean;
  onClose: () => void;
  title: string;
  subtitle?: string;
  className?: string;
  children: React.ReactNode;
}

export function ModalDialog({
  open,
  onClose,
  title,
  subtitle,
  className,
  children,
}: ModalDialogProps) {
  const ref = React.useRef<HTMLDialogElement>(null);
  const titleId = React.useId();

  React.useEffect(() => {
    const dlg = ref.current;
    if (!dlg) return;
    if (open) {
      if (!dlg.open) {
        dlg.showModal();
      }
    } else if (dlg.open) {
      dlg.close();
    }
  }, [open]);

  const handleCancel = (e: React.SyntheticEvent<HTMLDialogElement>) => {
    e.preventDefault();
    onClose();
  };

  const handleBackdropClick = (e: React.MouseEvent<HTMLDialogElement>) => {
    const dlg = ref.current;
    if (!dlg) return;
    const rect = dlg.getBoundingClientRect();
    const outside =
      e.clientX < rect.left ||
      e.clientX > rect.right ||
      e.clientY < rect.top ||
      e.clientY > rect.bottom;
    if (outside) {
      onClose();
    }
  };

  return (
    <dialog
      ref={ref}
      aria-labelledby={titleId}
      onCancel={handleCancel}
      onClick={handleBackdropClick}
      className={cn(
        "m-auto w-[min(94vw,46rem)] max-h-[88dvh] rounded-xl border border-[var(--border-strong)] bg-[var(--card)] p-0 text-[var(--fg)] shadow-none",
        "open:flex open:flex-col",
        className
      )}
    >
      <div className="flex items-start justify-between gap-3 border-b border-[var(--border)] px-4 py-3.5 sm:px-5">
        <div className="min-w-0 space-y-0.5">
          <h1 id={titleId} className="text-sm sm:text-base font-semibold tracking-tight text-balance">
            {title}
          </h1>
          {subtitle ? (
            <p className="text-xs text-[var(--fg-muted)] [overflow-wrap:anywhere]">{subtitle}</p>
          ) : null}
        </div>
        <Button
          type="button"
          variant="ghost"
          size="icon"
          onClick={onClose}
          aria-label="Đóng cửa sổ chi tiết"
          autoFocus
        >
          <X className="size-4" aria-hidden="true" />
        </Button>
      </div>

      <div className="zkc-scroller flex-1 overflow-y-auto p-4 sm:p-5 min-w-0">
        {children}
      </div>
    </dialog>
  );
}
