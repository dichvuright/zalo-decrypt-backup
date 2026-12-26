import { Check, ArrowRight } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { cn } from "@/lib/utils";
import type { NavSection } from "@/types/zkc";

export interface QuickStartStepperProps {
  stepScanned: boolean;
  stepHasDkey: boolean;
  stepDecrypted: boolean;
  stepAnalyzed: boolean;
  onJumpToSection: (section: NavSection) => void;
  onScanMachine: () => void;
  scanning: boolean;
}

export function QuickStartStepper({
  stepScanned,
  stepHasDkey,
  stepDecrypted,
  stepAnalyzed,
  onJumpToSection,
  onScanMachine,
  scanning,
}: QuickStartStepperProps) {
  const steps = [
    {
      num: 1,
      title: "Quét máy",
      desc: "Phát hiện app Zalo & UID đang dùng.",
      done: stepScanned,
      active: !stepScanned,
    },
    {
      num: 2,
      title: "Tìm khóa mã hóa",
      desc: "Bắt dkey qua proxy hoặc dán thủ công.",
      done: stepHasDkey,
      active: stepScanned && !stepHasDkey,
    },
    {
      num: 3,
      title: "Giải mã backup",
      desc: "Chọn file .zl.zip / .zip và giải nén.",
      done: stepDecrypted,
      active: stepHasDkey && !stepDecrypted,
    },
    {
      num: 4,
      title: "Phân tích dữ liệu",
      desc: "Xem thống kê, hội thoại, tệp & media.",
      done: stepAnalyzed,
      active: stepDecrypted && !stepAnalyzed,
    },
  ];

  const completedCount = steps.filter((s) => s.done).length;

  return (
    <Card aria-labelledby="quickstart-title">
      <CardHeader className="flex flex-col gap-2 @[520px]/main:flex-row @[520px]/main:items-center @[520px]/main:justify-between pb-1">
        <div className="flex flex-wrap items-center gap-2 min-w-0">
          <CardTitle id="quickstart-title">Quy trình nhanh 4 bước</CardTitle>
          <Badge variant="secondary" className="font-mono tabular-nums">
            {completedCount}/4 hoàn thành
          </Badge>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          {!stepScanned ? (
            <Button type="button" size="sm" onClick={onScanMachine} disabled={scanning}>
              {scanning ? "Đang quét..." : "Quét ngay"}
            </Button>
          ) : null}
          <Button
            type="button"
            size="sm"
            variant="outline"
            onClick={() => onJumpToSection("analyzer")}
            className="h-8 border-border/70"
          >
            <span>Mở Phân tích dữ liệu</span>
            <ArrowRight className="size-3.5" aria-hidden="true" />
          </Button>
        </div>
      </CardHeader>

      <CardContent>
        <ol className="grid grid-cols-1 gap-2.5 @[480px]/main:grid-cols-2 @[780px]/main:grid-cols-4">
          {steps.map((step) => (
            <li
              key={step.num}
              className={cn(
                "rounded-lg border p-3 transition-colors min-w-0",
                step.done
                  ? "border-border/70 bg-surface/75"
                  : step.active
                    ? "border-[var(--border-strong)] bg-surface"
                    : "border-border/60 bg-background/60"
              )}
            >
              <div className="flex items-center gap-2 min-w-0">
                <span
                  className={cn(
                    "flex size-5 shrink-0 items-center justify-center rounded-full text-[11px] font-semibold font-mono tabular-nums",
                    step.done
                      ? "bg-[var(--success-fg)] text-background"
                      : step.active
                        ? "bg-primary text-primary-foreground"
                        : "bg-surface text-muted-foreground border border-border/70"
                  )}
                  aria-hidden="true"
                >
                  {step.done ? <Check className="size-3 stroke-[2.5]" /> : step.num}
                </span>
                <span className="text-xs font-semibold text-foreground truncate">
                  {step.title}
                </span>
              </div>
              <p className="mt-1.5 text-[11px] leading-relaxed text-muted-foreground">
                {step.desc}
              </p>
            </li>
          ))}
        </ol>
      </CardContent>
    </Card>
  );
}
