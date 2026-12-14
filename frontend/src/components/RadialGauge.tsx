import React, { useEffect, useState } from 'react';

interface RadialGaugeProps {
  value: number;
  label: string;
  sublabel?: string;
  mode?: 'safety' | 'risk';
  size?: number;
}

export const RadialGauge: React.FC<RadialGaugeProps> = ({
  value,
  label,
  sublabel,
  mode = 'safety',
  size = 188,
}) => {
  const [animatedValue, setAnimatedValue] = useState(0);

  useEffect(() => {
    const id = requestAnimationFrame(() => {
      setAnimatedValue(Math.max(0, Math.min(100, value)));
    });
    return () => cancelAnimationFrame(id);
  }, [value]);

  const strokeWidth = 12;
  const radius = (size - strokeWidth) / 2;
  const circumference = 2 * Math.PI * radius;
  const dashOffset = circumference - (animatedValue / 100) * circumference;

  const getColor = () => {
    if (mode === 'safety') {
      if (value >= 80) return '#10B981';
      if (value >= 50) return '#F59E0B';
      return '#EF4444';
    }
    if (value >= 70) return '#EF4444';
    if (value >= 35) return '#F59E0B';
    return '#10B981';
  };

  const color = getColor();

  return (
    <div
      className="relative inline-flex items-center justify-center select-none"
      style={{ width: size, height: size }}
    >
      <svg width={size} height={size} className="-rotate-90">
        <defs>
          <filter id={`glow-${mode}`} x="-20%" y="-20%" width="140%" height="140%">
            <feGaussianBlur stdDeviation="3.5" result="blur" />
            <feComposite in="SourceGraphic" in2="blur" operator="over" />
          </filter>
        </defs>
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          fill="none"
          stroke="rgba(148, 163, 184, 0.14)"
          strokeWidth={strokeWidth}
        />
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          fill="none"
          stroke={color}
          strokeWidth={strokeWidth}
          strokeLinecap="round"
          strokeDasharray={circumference}
          strokeDashoffset={dashOffset}
          filter={`url(#glow-${mode})`}
          style={{
            transition: 'stroke-dashoffset 0.9s cubic-bezier(0.22, 1, 0.36, 1), stroke 0.4s ease',
          }}
        />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center text-center px-3">
        <span
          className="font-mono text-3xl font-bold tracking-tight"
          style={{ color }}
        >
          {animatedValue}
          <span className="text-base text-slate-400 font-medium">/100</span>
        </span>
        <span className="mt-1 text-xs font-semibold uppercase tracking-wider text-slate-200">
          {label}
        </span>
        {sublabel && (
          <span className="mt-0.5 text-[11px] text-slate-400">{sublabel}</span>
        )}
      </div>
    </div>
  );
};
