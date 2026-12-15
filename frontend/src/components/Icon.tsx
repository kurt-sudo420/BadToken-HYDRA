// The platform's one icon set: Lucide, 1.75px stroke on a 24px grid.
// Icons are imported individually so the single-file report only carries the
// glyphs it uses. Decorative: always aria-hidden, the label is in the text.
import {
  Activity, Check, ChartColumn, ChevronDown, ChevronRight, ClipboardCheck, Columns3, Crosshair, Download, Dot, ExternalLink,
  FileSearch, FileText, FlaskConical, Globe, Grid3x3, History, Info, Layers, LayoutGrid, Library, ListFilter, Menu,
  PanelLeftClose, PanelLeftOpen, Play, Plug, Radio, RefreshCw, Rows3, ScanLine, Search, Server, Settings, ShieldAlert,
  ShieldCheck, SlidersHorizontal, Square, TableProperties, TriangleAlert, Upload, X, Calendar, type LucideIcon,
} from "lucide-react";

const ICONS = {
  overview: LayoutGrid, assessments: ClipboardCheck, findings: ShieldAlert, targets: Server, coverage: Grid3x3,
  evidence: FileSearch, frameworks: Layers, atlas: Crosshair, owasp: ShieldCheck, research: FlaskConical,
  benchmarks: ChartColumn, experiments: TableProperties, ablation: SlidersHorizontal, reports: FileText,
  integrations: Plug, settings: Settings, search: Search, chevron: ChevronRight, down: ChevronDown,
  refresh: RefreshCw, download: Download, close: X, menu: Menu, collapse: PanelLeftClose, expand: PanelLeftOpen,
  external: ExternalLink, filter: ListFilter, play: Play, calendar: Calendar, columns: Columns3, live: Radio,
  upload: Upload, info: Info, warning: TriangleAlert, check: Check, dot: Dot,
  scanner: ScanLine, activity: Activity, history: History, library: Library, globe: Globe, stop: Square, rows: Rows3,
} satisfies Record<string, LucideIcon>;

export type IconName = keyof typeof ICONS;
export function Icon({ name, size = 16, className = "" }: { name: IconName; size?: number; className?: string }) {
  const C = ICONS[name];
  return <C aria-hidden="true" focusable="false" width={size} height={size} strokeWidth={1.75} className={`icon ${className}`} />;
}
