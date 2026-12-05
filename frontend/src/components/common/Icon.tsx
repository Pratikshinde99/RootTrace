import React from 'react'
import {
  Network,
  Plus,
  ArrowLeft,
  ArrowDown,
  ArrowRight,
  ArrowUp,
  FileText,
  Zap,
  Bookmark,
  Bug,
  Check,
  CheckCircle2,
  ChevronRight,
  ChevronUp,
  ChevronDown,
  X,
  CloudCheck,
  Code2,
  GitCommit,
  Copy,
  Download,
  Folder,
  Variable,
  Scale,
  Wrench,
  Share2,
  Info,
  Inbox,
  Layers,
  List,
  Lock,
  ExternalLink,
  Brain,
  Minus,
  Search,
  Shield,
  FileCode,
  RefreshCw,
  Table,
  Terminal,
  Activity,
  ToggleLeft,
  ToggleRight,
  MousePointerClick,
  MoveRight,
  SlidersHorizontal,
  ShieldCheck,
  AlertTriangle,
  Maximize2,
  Minimize2,
  ZoomIn,
  ZoomOut,
  HelpCircle,
  Eye,
  EyeOff,
  Sparkles,
} from 'lucide-react'

export type IconName =
  | 'account_tree'
  | 'add'
  | 'arrow_back'
  | 'arrow_downward'
  | 'arrow_forward'
  | 'arrow_upward'
  | 'article'
  | 'bolt'
  | 'bookmark'
  | 'bug_report'
  | 'check'
  | 'check_circle'
  | 'chevron_right'
  | 'close'
  | 'cloud_done'
  | 'code'
  | 'commit'
  | 'content_copy'
  | 'device_hub'
  | 'download'
  | 'expand_less'
  | 'expand_more'
  | 'file_download'
  | 'folder'
  | 'function'
  | 'gavel'
  | 'healing'
  | 'hub'
  | 'inbox'
  | 'info'
  | 'layers'
  | 'list'
  | 'lock'
  | 'open_in_new'
  | 'psychology'
  | 'remove'
  | 'search'
  | 'security'
  | 'source'
  | 'south'
  | 'sync'
  | 'table_view'
  | 'terminal'
  | 'timeline'
  | 'toggle_off'
  | 'toggle_on'
  | 'touch_app'
  | 'trending_flat'
  | 'tune'
  | 'verified'
  | 'warning'
  | 'fullscreen'
  | 'fullscreen_exit'
  | 'zoom_in'
  | 'zoom_out'
  | 'help_outline'
  | 'visibility'
  | 'visibility_off'
  | string

interface IconProps extends React.SVGProps<SVGSVGElement> {
  name: IconName
  size?: number
  className?: string
  'aria-hidden'?: boolean | 'true' | 'false'
}

const ICON_MAP: Record<string, React.ComponentType<{ size?: number; className?: string; strokeWidth?: number }>> = {
  account_tree: Network,
  add: Plus,
  arrow_back: ArrowLeft,
  arrow_downward: ArrowDown,
  arrow_forward: ArrowRight,
  arrow_upward: ArrowUp,
  article: FileText,
  bolt: Zap,
  bookmark: Bookmark,
  bug_report: Bug,
  check: Check,
  check_circle: CheckCircle2,
  chevron_right: ChevronRight,
  close: X,
  cloud_done: CloudCheck,
  code: Code2,
  commit: GitCommit,
  content_copy: Copy,
  device_hub: Network,
  download: Download,
  expand_less: ChevronUp,
  expand_more: ChevronDown,
  file_download: Download,
  folder: Folder,
  function: Variable,
  gavel: Scale,
  healing: Wrench,
  hub: Share2,
  inbox: Inbox,
  info: Info,
  layers: Layers,
  list: List,
  lock: Lock,
  open_in_new: ExternalLink,
  psychology: Brain,
  remove: Minus,
  search: Search,
  security: Shield,
  source: FileCode,
  south: ArrowDown,
  sync: RefreshCw,
  table_view: Table,
  terminal: Terminal,
  timeline: Activity,
  toggle_off: ToggleLeft,
  toggle_on: ToggleRight,
  touch_app: MousePointerClick,
  trending_flat: MoveRight,
  tune: SlidersHorizontal,
  verified: ShieldCheck,
  warning: AlertTriangle,
  fullscreen: Maximize2,
  fullscreen_exit: Minimize2,
  zoom_in: ZoomIn,
  zoom_out: ZoomOut,
  help_outline: HelpCircle,
  visibility: Eye,
  visibility_off: EyeOff,
}

export const Icon: React.FC<IconProps> = ({
  name,
  size,
  className = '',
  'aria-hidden': ariaHidden = true,
  ...rest
}) => {
  const normalizedKey = name.trim().toLowerCase()
  const Component = ICON_MAP[normalizedKey] || Sparkles

  // If size is not explicitly passed, let Tailwind or default SVG size take precedence
  // In lucide-react, default size is 24, but in our UI many icons are 14-20px.
  // We can extract pixel size from className like text-[16px] or text-[18px] or w-4 h-4 if not provided
  let computedSize = size
  if (!computedSize) {
    const textPxMatch = className.match(/text-\[(\d+)px\]/)
    if (textPxMatch) {
      computedSize = parseInt(textPxMatch[1], 10)
    } else if (className.includes('w-3') || className.includes('h-3')) {
      computedSize = 12
    } else if (className.includes('w-4') || className.includes('h-4')) {
      computedSize = 16
    } else if (className.includes('w-5') || className.includes('h-5')) {
      computedSize = 20
    } else if (className.includes('w-6') || className.includes('h-6')) {
      computedSize = 24
    } else if (className.includes('w-7') || className.includes('h-7')) {
      computedSize = 28
    } else if (className.includes('w-8') || className.includes('h-8')) {
      computedSize = 32
    } else {
      computedSize = 16
    }
  }

  return (
    <Component
      size={computedSize}
      strokeWidth={2}
      className={`inline-block shrink-0 align-middle ${className}`}
      aria-hidden={ariaHidden}
      {...(rest as any)}
    />
  )
}

export default Icon
