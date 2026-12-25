// Same projection as public/worldmap-dots.svg: equirectangular, 1600x640, latitude 80 to -58.
export const MAP_W = 1600;
export const MAP_H = 640;

export function project(lat: number, lon: number): [number, number] {
  return [((lon + 180) / 360) * MAP_W, ((80 - lat) / 138) * MAP_H];
}

// Rough country centres, enough to draw an arc. Unknown countries get no arc.
const CENTRES: Record<string, [number, number]> = {
  NG: [9.1, 8.7], NL: [52.1, 5.3], DE: [51.2, 10.4], FR: [46.6, 2.2], GB: [54.0, -2.0],
  US: [39.8, -98.6], CA: [56.1, -106.3], BR: [-14.2, -51.9], AR: [-38.4, -63.6],
  RU: [55.8, 37.6], UA: [48.4, 31.2], CN: [35.9, 104.2], HK: [22.3, 114.2],
  JP: [36.2, 138.3], KR: [35.9, 127.8], IN: [20.6, 79.0], SG: [1.35, 103.8],
  VN: [14.1, 108.3], ID: [-0.8, 113.9], TR: [39.0, 35.2], IR: [32.4, 53.7],
  ZA: [-30.6, 22.9], KE: [-0.02, 37.9], EG: [26.8, 30.8], GH: [7.9, -1.0],
  AU: [-25.3, 133.8], MX: [23.6, -102.6], PL: [51.9, 19.1], RO: [45.9, 24.97],
  SE: [60.1, 18.6], IT: [41.9, 12.6], ES: [40.5, -3.7], TH: [15.9, 100.99],
};

export function centre(country: string | null): [number, number] | null {
  if (!country) return null;
  const c = CENTRES[country.toUpperCase()];
  return c ? project(c[0], c[1]) : null;
}

export function arcPath(from: [number, number], to: [number, number]): string {
  const [x1, y1] = from;
  const [x2, y2] = to;
  const d = Math.hypot(x2 - x1, y2 - y1) || 1;
  // bow the line sideways from its own direction, towards the top of the map
  let nx = -(y2 - y1) / d;
  let ny = (x2 - x1) / d;
  if (ny > 0 || (ny === 0 && nx > 0)) {
    nx = -nx;
    ny = -ny;
  }
  const bend = Math.max(40, d * 0.3);
  const cx = (x1 + x2) / 2 + nx * bend;
  const cy = (y1 + y2) / 2 + ny * bend;
  return `M${x1.toFixed(1)} ${y1.toFixed(1)} Q${cx.toFixed(0)} ${cy.toFixed(0)} ${x2.toFixed(1)} ${y2.toFixed(1)}`;
}
