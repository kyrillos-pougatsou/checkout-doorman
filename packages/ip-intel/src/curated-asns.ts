/**
 * Curated ASN classification sets applied to every range of the ASN feed.
 *
 * Only networks whose whole address space fits the class are listed. Brands
 * that rent capacity from shared hosts instead of announcing their own ASN are
 * covered by the CIDR feeds and by the shared hosts listed below.
 */
import { FLAG_HOSTING, FLAG_MOBILE_CGNAT, FLAG_VPN } from '#ip-intel/format';

/** Cloud, VPS, dedicated server, colocation and CDN networks. */
export const HOSTING_ASNS: ReadonlySet<number> = new Set([
  // Amazon Web Services
  16509, 14618, 8987, 7224,
  // Google / Google Cloud
  15169, 396982, 19527,
  // Microsoft Azure
  8075, 8068, 8069,
  // Hetzner
  24940, 213230, 212317,
  // OVH
  16276,
  // DigitalOcean
  14061, 393406, 46652,
  // Vultr (The Constant Company / Choopa)
  20473,
  // Akamai Connected Cloud (Linode) and Akamai
  63949, 20940, 16625, 21342, 36183,
  // Cloudflare, Fastly, G-Core
  13335, 209242, 54113, 199524,
  // Contabo
  51167, 141995, 40021,
  // Scaleway
  12876,
  // Leaseweb
  60781, 28753, 30633, 59253, 7203, 19148, 27411, 32613, 38930, 133752, 134351, 136988, 205544, 393886,
  394380, 395954, 396190, 396362,
  // WorldStream, M247, Datacamp / CDN77
  49981, 9009, 60068, 212238,
  // Oracle Cloud, IBM Cloud, Rackspace, Equinix Metal
  31898, 36351, 27357, 33070, 54825,
  // Alibaba Cloud, Tencent Cloud, Huawei Cloud, UCloud
  45102, 37963, 132203, 45090, 133478, 136907, 55990, 135377,
  // ColoCrossing, FranTech (BuyVM), Multacom, Psychz, Sharktech
  36352, 53667, 35916, 40676, 46844,
  // Hostinger, IONOS, Strato, Host Europe, netcup, myLoc, velia, aurologic, firstcolo
  47583, 8560, 6724, 20773, 8972, 197540, 24961, 29066, 30823, 44066,
  // Selectel, Timeweb, Aeza, REG.RU, Beget, JSC IOT, Yandex Cloud
  49505, 50340, 9123, 210644, 216246, 197695, 198610, 29182, 200350,
  // Voxility, WorkTitans, Clouvider, xTom, Melbicom, HOSTKEY, Serverius, NForce, i3D.net
  3223, 209847, 62240, 3214, 8849, 57043, 50673, 43350, 49544,
  // Kamatera, HostHatch, Zenlayer, Cherry Servers, Servers.com, Hivelocity, Nocix, Limestone
  36007, 63473, 21859, 16125, 59642, 7979, 29802, 33387, 46475,
  // GoDaddy, Namecheap, DreamHost, Liquid Web, Unified Layer, A2 Hosting
  26496, 22612, 26347, 32244, 46606, 55293,
  // UpCloud, Ikoula, Gandi, Aruba
  202053, 21409, 29169, 31034,
  // tzulo, ReliableSite, Krypt, Enzu, RouterHosting, Performive, Latitude.sh
  11878, 23470, 35908, 18978, 14956, 46562, 262287,
  // SAKURA Internet
  7684, 9370, 9371,
]);

/** Networks operated by, or predominantly carrying, commercial VPN and secure-gateway exits. */
export const VPN_ASNS: ReadonlySet<number> = new Set([
  // Mullvad (31173 Services)
  39351, 49399, 216025,
  // Proton VPN
  209103, 199218, 208172,
  // Nord (PacketHub, formerly Tefincom)
  136787, 141039, 147049, 207137, 272096,
  // IVPN, Windscribe
  203619, 397540,
  // Datacamp and M247: shared exit hosts for many VPN brands
  212238, 60068, 9009,
  // Zscaler secure web gateway
  62044, 22616, 53813,
]);

/** Mobile carriers: subscribers sit behind carrier-grade NAT pools. */
export const MOBILE_CGNAT_ASNS: ReadonlySet<number> = new Set([
  // United States: T-Mobile, Verizon Wireless (Cellco), AT&T Mobility, UScellular
  21928, 22140, 22394, 6167, 20057, 6614,
  // Canada, Mexico: Bell Mobility, Telcel, AT&T Mexico
  36522, 28403, 28469,
  // Brazil, Colombia, Peru, Chile: Claro, Vivo, TIM, Comcel
  22085, 26599, 26615, 26611, 12252, 27995,
  // India: Jio, Airtel Mobility, Vodafone Idea
  55836, 45609, 38266, 55644,
  // Pakistan, Bangladesh: Telenor, Jazz, Zong, Grameenphone, Robi, Banglalink
  24499, 45669, 59257, 24389, 24432, 45245,
  // Japan, Korea, China: NTT Docomo, SoftBank Mobile, KDDI, Rakuten Mobile, SK Telecom, China Mobile
  9605, 17505, 2516, 138384, 23720, 9644, 9808,
  // Southeast Asia: Viettel, MobiFone, Telkomsel, XL Axiata, Three Indonesia, Globe, Smart, dtac, True Move
  7552, 24086, 131429, 23693, 24203, 45727, 132199, 10139, 24378, 132061,
  // United Kingdom, Ireland: Three, O2, Vodafone
  206067, 60339, 35228, 25135, 13280,
  // France, Germany, Italy, Spain, Switzerland: Free Mobile, Telefonica Germany, Wind Tre, TIM, Xfera, Salt
  51207, 12638, 24608, 16232, 16299, 15796,
  // Poland, Romania: T-Mobile Polska, Plus, Play, Orange Romania
  12912, 8374, 39603, 8953,
  // Russia, Ukraine, Turkey: MegaFon, Yota, Beeline, Tele2, Kyivstar, Vodafone Ukraine, lifecell, Turkcell, TT Mobil
  31133, 25159, 31213, 47395, 16345, 15378, 41330, 15895, 21497, 34058, 16135, 15897, 20978,
  // Africa, Middle East: MTN, Vodacom, Safaricom, Airtel Nigeria, Glo, Vodafone Egypt, Orange Egypt
  16637, 29465, 29975, 33771, 36873, 37148, 36935, 37069,
]);

/** Flag bitmask implied by an ASN alone (0 when the ASN is not curated). */
export function curatedAsnFlags(asn: number): number {
  let flags = 0;
  if (HOSTING_ASNS.has(asn)) flags |= FLAG_HOSTING;
  if (VPN_ASNS.has(asn)) flags |= FLAG_VPN;
  if (MOBILE_CGNAT_ASNS.has(asn)) flags |= FLAG_MOBILE_CGNAT;
  return flags;
}
