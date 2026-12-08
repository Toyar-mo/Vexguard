import { useMemo } from 'react';
import { encode } from 'uqr';

interface QrCodeSvgProps {
  value: string;
  size?: number;
  label?: string;
}

export function QrCodeSvg({ value, size = 164, label = 'Vault share QR code' }: QrCodeSvgProps) {
  const { pathD, viewSize } = useMemo(() => {
    const result = encode(value, { ecc: 'M', border: 2 });
    const modules = result.data;
    const count = modules.length;
    const parts: string[] = [];

    for (let y = 0; y < count; y++) {
      const row = modules[y];
      for (let x = 0; x < count; x++) {
        if (row[x]) {
          parts.push(`M${x},${y}h1v1h-1z`);
        }
      }
    }

    return {
      pathD: parts.join(''),
      viewSize: count,
    };
  }, [value]);

  return (
    <div
      className="inline-flex items-center justify-center rounded-lg border border-[#252E3D] bg-white p-2.5 shadow-sm"
      role="img"
      aria-label={label}
    >
      <svg
        width={size}
        height={size}
        viewBox={`0 0 ${viewSize} ${viewSize}`}
        shapeRendering="crispEdges"
        className="block"
      >
        <rect width={viewSize} height={viewSize} fill="#FFFFFF" />
        <path d={pathD} fill="#0B0E11" />
      </svg>
    </div>
  );
}
