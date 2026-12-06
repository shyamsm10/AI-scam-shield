import { Component, type ReactNode, useEffect, useMemo, useRef, useState } from "react";
import { Canvas, useFrame } from "@react-three/fiber";
import * as THREE from "three";
import type { RedFlag, VerdictType } from "../../types/api";

interface SignalChannel {
  key: string;
  label: string;
  level: number;
  color: string;
}

interface RiskMeter3DProps {
  verdict: VerdictType | null;
  confidenceScore: number | null;
  redFlags: RedFlag[];
  isScanning: boolean;
}

const SEVERITY_WEIGHT: Record<RedFlag["severity"], number> = {
  low: 0.3,
  medium: 0.56,
  high: 0.82,
  critical: 1.0,
};

function severityToHex(level: number, verdict: VerdictType | null): string {
  if (level >= 0.78) return "#EB6B5E";
  if (level >= 0.4) return "#DFB052";
  if (verdict === "Safe") return "#74B486";
  return "#474334";
}

function computeSignalChannels(
  redFlags: RedFlag[],
  verdict: VerdictType | null
): SignalChannel[] {
  const buckets: Record<string, number> = {
    domain: 0,
    urgency: 0,
    credentials: 0,
    payment: 0,
    technical: 0,
  };

  for (const flag of redFlags) {
    const w = SEVERITY_WEIGHT[flag.severity] ?? 0.4;
    const cat = flag.category.toLowerCase();
    if (
      cat.includes("domain") ||
      cat.includes("tld") ||
      cat.includes("homograph") ||
      cat.includes("ip_literal") ||
      cat.includes("shortener") ||
      cat.includes("redirect") ||
      cat.includes("link")
    ) {
      buckets.domain = Math.max(buckets.domain, w);
    } else if (cat.includes("urgency") || cat.includes("authority")) {
      buckets.urgency = Math.max(buckets.urgency, w);
    } else if (cat.includes("credential") || cat.includes("userinfo")) {
      buckets.credentials = Math.max(buckets.credentials, w);
    } else if (cat.includes("payment") || cat.includes("fake_offer")) {
      buckets.payment = Math.max(buckets.payment, w);
    } else {
      buckets.technical = Math.max(buckets.technical, w);
    }
  }

  const baseFloor = verdict === "Safe" ? 0.18 : 0.08;
  const defs: Array<[string, string, number]> = [
    ["domain", "Origin", buckets.domain],
    ["urgency", "Urgency", buckets.urgency],
    ["credentials", "Logins", buckets.credentials],
    ["payment", "Money", buckets.payment],
    ["technical", "Payload", buckets.technical],
  ];

  return defs.map(([key, label, raw]) => {
    const level = raw > 0 ? raw : baseFloor;
    return {
      key,
      label,
      level,
      color: raw > 0 ? severityToHex(raw, verdict) : verdict === "Safe" ? "#74B486" : "#3a3827",
    };
  });
}

function SignalBarMesh({
  x,
  targetHeight,
  colorHex,
  isScanning,
  index,
}: {
  x: number;
  targetHeight: number;
  colorHex: string;
  isScanning: boolean;
  index: number;
}) {
  const meshRef = useRef<THREE.Mesh>(null);
  const color = useMemo(() => new THREE.Color(colorHex), [colorHex]);

  useFrame((state, delta) => {
    if (!meshRef.current) return;
    const activeTarget = isScanning
      ? 0.3 + Math.abs(Math.sin(state.clock.getElapsedTime() * 4.5 + index * 0.7)) * 0.7
      : Math.max(0.08, targetHeight * 1.35);
    meshRef.current.scale.y = THREE.MathUtils.lerp(
      meshRef.current.scale.y,
      activeTarget,
      Math.min(1, delta * 8)
    );
    meshRef.current.position.y = -0.68 + meshRef.current.scale.y * 0.5;
  });

  return (
    <group position={[x, 0, 0]}>
      <mesh position={[0, 0, -0.14]}>
        <boxGeometry args={[0.38, 1.44, 0.05]} />
        <meshStandardMaterial color="#15140f" metalness={0.4} roughness={0.7} />
      </mesh>
      <mesh ref={meshRef} position={[0, -0.6, 0]} scale={[1, 0.1, 1]}>
        <boxGeometry args={[0.34, 1, 0.22]} />
        <meshStandardMaterial
          color={color}
          emissive={color}
          emissiveIntensity={isScanning ? 0.35 : 0.22}
          metalness={0.25}
          roughness={0.45}
        />
      </mesh>
    </group>
  );
}

class WebGLErrorBoundary extends Component<
  { fallback: ReactNode; children: ReactNode },
  { hasError: boolean }
> {
  state = { hasError: false };

  static getDerivedStateFromError(): { hasError: boolean } {
    return { hasError: true };
  }

  render() {
    if (this.state.hasError) {
      return this.props.fallback;
    }
    return this.props.children;
  }
}

function StaticSpectrumFallback({
  channels,
  label,
}: {
  channels: SignalChannel[];
  label: string;
}) {
  return (
    <div
      role="img"
      aria-label={label}
      style={{
        height: "100%",
        display: "flex",
        alignItems: "flex-end",
        justifyContent: "space-between",
        gap: "8px",
        padding: "10px 12px 8px 12px",
      }}
    >
      {channels.map((ch) => (
        <div
          key={ch.key}
          style={{
            flex: 1,
            height: "100%",
            display: "flex",
            flexDirection: "column",
            justifyContent: "flex-end",
            alignItems: "center",
          }}
        >
          <div
            style={{
              width: "100%",
              maxWidth: "22px",
              height: `${Math.round(ch.level * 100)}%`,
              minHeight: "5px",
              background: ch.color,
              transition: "height 0.25s ease",
            }}
          />
        </div>
      ))}
    </div>
  );
}

export function RiskMeter3D({
  verdict,
  confidenceScore,
  redFlags,
  isScanning,
}: RiskMeter3DProps) {
  const [reducedMotion, setReducedMotion] = useState(false);
  const [webglReady, setWebglReady] = useState(false);

  useEffect(() => {
    const mq = window.matchMedia("(prefers-reduced-motion: reduce)");
    setReducedMotion(mq.matches);
    const onChange = (e: MediaQueryListEvent) => setReducedMotion(e.matches);
    mq.addEventListener("change", onChange);

    try {
      const canvas = document.createElement("canvas");
      const gl = canvas.getContext("webgl2") || canvas.getContext("webgl");
      setWebglReady(Boolean(gl));
    } catch {
      setWebglReady(false);
    }

    return () => mq.removeEventListener("change", onChange);
  }, []);

  const channels = useMemo(
    () => computeSignalChannels(redFlags, verdict),
    [redFlags, verdict]
  );

  const ariaSummary = isScanning
    ? "Scanning threat signal channels"
    : verdict
      ? `Risk signal channels for ${verdict} verdict (${confidenceScore ?? 0}% confidence)`
      : "Threat signal channels standing by";

  const fallback = <StaticSpectrumFallback channels={channels} label={ariaSummary} />;

  return (
    <div
      role="region"
      aria-label={ariaSummary}
      style={{
        border: "1px solid var(--desk-border)",
        background: "var(--desk)",
        marginBottom: "1rem",
      }}
    >
      <div style={{ height: "86px", position: "relative" }}>
        {reducedMotion || !webglReady ? (
          fallback
        ) : (
          <WebGLErrorBoundary fallback={fallback}>
            <Canvas
              camera={{ position: [0, 0.18, 3.0], fov: 32 }}
              dpr={[1, 1.75]}
              gl={{ antialias: true, alpha: true, powerPreference: "low-power" }}
            >
              <ambientLight intensity={0.9} />
              <directionalLight position={[2, 4, 4]} intensity={1.0} color="#eae3d3" />
              <group rotation={[-0.12, 0, 0]}>
                {channels.map((ch, idx) => (
                  <SignalBarMesh
                    key={ch.key}
                    x={(idx - 2) * 0.62}
                    targetHeight={ch.level}
                    colorHex={isScanning ? "#EAE3D3" : ch.color}
                    isScanning={isScanning}
                    index={idx}
                  />
                ))}
              </group>
            </Canvas>
          </WebGLErrorBoundary>
        )}
      </div>

      <div
        style={{
          display: "grid",
          gridTemplateColumns: "repeat(5, 1fr)",
          borderTop: "1px dotted #3a3827",
          background: "var(--desk-2)",
        }}
      >
        {channels.map((ch, idx) => (
          <div
            key={ch.key}
            style={{
              padding: "4px 4px",
              textAlign: "center",
              borderRight: idx < 4 ? "1px dotted #3a3827" : "none",
              fontSize: "10px",
              color: "var(--desk-muted)",
            }}
          >
            {ch.label}
          </div>
        ))}
      </div>
    </div>
  );
}
