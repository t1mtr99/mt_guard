// MTGUARD brand images. The official files are in /assets/brand (mtguard-*.png, unchanged);
// the numbered files are the same images scaled down proportionally for the web.
// One place decides which variant goes where:
//   horizontal (colour)  -> light backgrounds (portal header, sign-in card)
//   horizontal-white     -> dark backgrounds (staff sidebar)
//   primary / -white     -> vertical logo where there is height (sign-in panels)
//   symbol               -> compact spaces on light backgrounds (mobile header)
//   app icon             -> compact spaces on dark backgrounds, favicon, home-screen icon
import { h } from '../lib/dom.js';

const B = '/assets/brand/mtguard';
const NAME = 'MTGUARD';
// intrinsic ratios of the originals: horizontal 4000 x 775, primary 4000 x 2695, symbol 3641 x 4096
const SIZES = { 'logo-horizontal': [240, 46], 'logo-horizontal-white': [240, 46], 'logo-primary': [280, 189], 'logo-primary-white': [280, 189] };

function img(file, cls, alt) {
  const [w, hgt] = SIZES[file];
  return h(`img.${cls}`, {
    src: `${B}-${file}-${w}.png`, srcset: `${B}-${file}-${w}.png 1x, ${B}-${file}-${w * 2}.png 2x`,
    alt, width: w, height: hgt, decoding: 'async', draggable: 'false',
  });
}

/** Horizontal logo. variant: 'white' (dark background), 'color', or 'auto' (follows the theme). */
export function brandLogo(variant = 'auto', { alt = NAME } = {}) {
  if (variant === 'white') return img('logo-horizontal-white', 'brand-logo', alt);
  if (variant === 'color') return img('logo-horizontal', 'brand-logo', alt);
  return h('span.brand-logo-auto', { role: 'img', 'aria-label': alt },
    img('logo-horizontal', 'brand-logo.logo-on-light', ''),
    img('logo-horizontal-white', 'brand-logo.logo-on-dark', ''));
}

/** Vertical (primary) logo. */
export function brandPrimary(variant = 'auto', { alt = NAME } = {}) {
  if (variant === 'white') return img('logo-primary-white', 'brand-primary', alt);
  if (variant === 'color') return img('logo-primary', 'brand-primary', alt);
  return h('span.brand-logo-auto', { role: 'img', 'aria-label': alt },
    img('logo-primary', 'brand-primary.logo-on-light', ''),
    img('logo-primary-white', 'brand-primary.logo-on-dark', ''));
}

/** Small mark: the symbol on light backgrounds, the app icon on dark ones (the symbol's navy
 *  parts would disappear there). `onDark` forces the app icon (e.g. the navy sidebar). */
export function brandSymbol({ alt = NAME, onDark = false } = {}) {
  const icon = h('img.brand-symbol.brand-icon', { src: `${B}-app-icon-32.png`, srcset: `${B}-app-icon-32.png 1x, ${B}-app-icon-64.png 2x`, alt: onDark ? alt : '', width: 32, height: 32, decoding: 'async' });
  if (onDark) return icon;
  icon.classList.add('logo-on-dark');
  return h('span.brand-symbol-auto', { role: 'img', 'aria-label': alt || null },
    h('img.brand-symbol.logo-on-light', { src: `${B}-symbol-64.png`, srcset: `${B}-symbol-64.png 1x, ${B}-symbol-128.png 2x`, alt: '', width: 64, height: 72, decoding: 'async' }),
    icon);
}

export const BRAND_NAME = NAME;
export const PORTAL_NAME = 'MTGUARD Pay';
