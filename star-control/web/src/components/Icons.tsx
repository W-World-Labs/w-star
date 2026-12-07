import type { SVGProps } from "react";

type IconProps = SVGProps<SVGSVGElement>;

export function StarMark({ className = "h-5 w-5", ...props }: IconProps) {
  return (
    <svg
      viewBox="0 0 24 24"
      fill="none"
      className={className}
      aria-hidden="true"
      {...props}
    >
      <path
        d="M12 2L14.55 9.45L22 12L14.55 14.55L12 22L9.45 14.55L2 12L9.45 9.45L12 2Z"
        fill="currentColor"
      />
      <circle cx="12" cy="12" r="2.1" fill="#09090b" fillOpacity="0.55" />
    </svg>
  );
}

function StrokeIcon({
  children,
  className = "h-4 w-4",
  ...props
}: IconProps & { children: React.ReactNode }) {
  return (
    <svg
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={1.75}
      strokeLinecap="round"
      strokeLinejoin="round"
      className={className}
      aria-hidden="true"
      {...props}
    >
      {children}
    </svg>
  );
}

export function IconArrowRight(props: IconProps) {
  return (
    <StrokeIcon {...props}>
      <path d="M5 12h14" />
      <path d="m13 6 6 6-6 6" />
    </StrokeIcon>
  );
}

export function IconArrowUpRight(props: IconProps) {
  return (
    <StrokeIcon {...props}>
      <path d="M7 17 17 7" />
      <path d="M8 7h9v9" />
    </StrokeIcon>
  );
}

export function IconCheck(props: IconProps) {
  return (
    <StrokeIcon {...props}>
      <path d="M20 6 9 17l-5-5" />
    </StrokeIcon>
  );
}

export function IconCopy(props: IconProps) {
  return (
    <StrokeIcon {...props}>
      <rect width="13" height="13" x="9" y="9" rx="2" />
      <path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1" />
    </StrokeIcon>
  );
}

export function IconTerminal(props: IconProps) {
  return (
    <StrokeIcon {...props}>
      <path d="m4 17 6-5-6-5" />
      <path d="M12 19h8" />
    </StrokeIcon>
  );
}

export function IconGlobe(props: IconProps) {
  return (
    <StrokeIcon {...props}>
      <circle cx="12" cy="12" r="9.5" />
      <path d="M2.5 12h19" />
      <path d="M12 2.5a14.5 14.5 0 0 1 0 19 14.5 14.5 0 0 1 0-19Z" />
    </StrokeIcon>
  );
}

export function IconServer(props: IconProps) {
  return (
    <StrokeIcon {...props}>
      <rect width="18" height="7" x="3" y="3" rx="1.5" />
      <rect width="18" height="7" x="3" y="14" rx="1.5" />
      <path d="M7 6.5h.01" />
      <path d="M7 17.5h.01" />
    </StrokeIcon>
  );
}

export function IconCpu(props: IconProps) {
  return (
    <StrokeIcon {...props}>
      <rect width="12" height="12" x="6" y="6" rx="2" />
      <rect width="4" height="4" x="10" y="10" rx="0.5" />
      <path d="M9 2v4M15 2v4M9 18v4M15 18v4M2 9h4M2 15h4M18 9h4M18 15h4" />
    </StrokeIcon>
  );
}

export function IconShield(props: IconProps) {
  return (
    <StrokeIcon {...props}>
      <path d="M12 2.5 4.5 5.5v6c0 4.8 3.2 8.9 7.5 10 4.3-1.1 7.5-5.2 7.5-10v-6L12 2.5Z" />
      <path d="m9.2 12.2 1.9 1.9 3.8-4.1" />
    </StrokeIcon>
  );
}

export function IconShieldAlert(props: IconProps) {
  return (
    <StrokeIcon {...props}>
      <path d="M12 2.5 4.5 5.5v6c0 4.8 3.2 8.9 7.5 10 4.3-1.1 7.5-5.2 7.5-10v-6L12 2.5Z" />
      <path d="M12 8.5v4" />
      <path d="M12 16h.01" />
    </StrokeIcon>
  );
}

export function IconZap(props: IconProps) {
  return (
    <StrokeIcon {...props}>
      <path d="M13 2 4 14h7l-1 8 10-12h-7l0-8Z" />
    </StrokeIcon>
  );
}

export function IconActivity(props: IconProps) {
  return (
    <StrokeIcon {...props}>
      <path d="M3 12h4l2.5-7 5 14 2.5-7h4" />
    </StrokeIcon>
  );
}

export function IconLayoutGrid(props: IconProps) {
  return (
    <StrokeIcon {...props}>
      <rect width="7" height="7" x="3" y="3" rx="1.5" />
      <rect width="7" height="7" x="14" y="3" rx="1.5" />
      <rect width="7" height="7" x="3" y="14" rx="1.5" />
      <rect width="7" height="7" x="14" y="14" rx="1.5" />
    </StrokeIcon>
  );
}

export function IconPlus(props: IconProps) {
  return (
    <StrokeIcon {...props}>
      <path d="M12 5v14M5 12h14" />
    </StrokeIcon>
  );
}

export function IconRefresh(props: IconProps) {
  return (
    <StrokeIcon {...props}>
      <path d="M21 12a9 9 0 0 0-15.4-6.4L3 8" />
      <path d="M3 3v5h5" />
      <path d="M3 12a9 9 0 0 0 15.4 6.4L21 16" />
      <path d="M16 16h5v5" />
    </StrokeIcon>
  );
}

export function IconLogOut(props: IconProps) {
  return (
    <StrokeIcon {...props}>
      <path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4" />
      <path d="m16 17 5-5-5-5" />
      <path d="M21 12H9" />
    </StrokeIcon>
  );
}

export function IconKey(props: IconProps) {
  return (
    <StrokeIcon {...props}>
      <circle cx="8" cy="15" r="4" />
      <path d="m11 12 8.5-8.5" />
      <path d="m16 7 2 2" />
      <path d="m18.5 4.5 2 2" />
    </StrokeIcon>
  );
}

export function IconClock(props: IconProps) {
  return (
    <StrokeIcon {...props}>
      <circle cx="12" cy="12" r="9" />
      <path d="M12 7v5l3 2" />
    </StrokeIcon>
  );
}

export function IconX(props: IconProps) {
  return (
    <StrokeIcon {...props}>
      <path d="M18 6 6 18M6 6l12 12" />
    </StrokeIcon>
  );
}

export function IconFlag(props: IconProps) {
  return (
    <StrokeIcon {...props}>
      <path d="M5 21V4" />
      <path d="M5 4h11l-1.8 4L16 12H5" />
    </StrokeIcon>
  );
}

export function IconMenu(props: IconProps) {
  return (
    <StrokeIcon {...props}>
      <path d="M4 7h16M4 12h16M4 17h16" />
    </StrokeIcon>
  );
}

export function IconPlug(props: IconProps) {
  return (
    <StrokeIcon {...props}>
      <path d="M12 22v-5" />
      <path d="M9 8V2M15 8V2" />
      <path d="M18 8v5a6 6 0 0 1-12 0V8h12Z" />
    </StrokeIcon>
  );
}

export function IconCamera(props: IconProps) {
  return (
    <StrokeIcon {...props}>
      <path d="M4 8.5A2.5 2.5 0 0 1 6.5 6h2l1.5-2h4l1.5 2h2A2.5 2.5 0 0 1 20 8.5v9a2.5 2.5 0 0 1-2.5 2.5h-11A2.5 2.5 0 0 1 4 17.5v-9Z" />
      <circle cx="12" cy="13" r="3.25" />
    </StrokeIcon>
  );
}

export function IconUpload(props: IconProps) {
  return (
    <StrokeIcon {...props}>
      <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4" />
      <path d="m17 8-5-5-5 5" />
      <path d="M12 3v12" />
    </StrokeIcon>
  );
}

export function IconSearch(props: IconProps) {
  return (
    <StrokeIcon {...props}>
      <circle cx="11" cy="11" r="7" />
      <path d="m20 20-3.5-3.5" />
    </StrokeIcon>
  );
}

export function IconAlertTriangle(props: IconProps) {
  return (
    <StrokeIcon {...props}>
      <path d="M10.3 3.9 2.3 18a2 2 0 0 0 1.7 3h16a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0Z" />
      <path d="M12 9v4" />
      <path d="M12 17h.01" />
    </StrokeIcon>
  );
}

export function IconChevronDown(props: IconProps) {
  return (
    <StrokeIcon {...props}>
      <path d="m6 9 6 6 6-6" />
    </StrokeIcon>
  );
}
