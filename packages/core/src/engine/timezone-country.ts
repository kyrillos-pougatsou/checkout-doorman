/**
 * IANA timezone -> ISO 3166-1 alpha-2 country, plus the region subtag of a
 * BCP 47 locale. Used as the device-side region evidence for regional pricing
 * and SMS destination checks. Unknown or region-less zones (`UTC`, `Etc/*`)
 * resolve to `null`, which callers treat as "no evidence", never as a mismatch.
 */

const ZONES_BY_COUNTRY: Record<string, string> = {
  AD: 'Europe/Andorra',
  AE: 'Asia/Dubai',
  AF: 'Asia/Kabul',
  AL: 'Europe/Tirane',
  AM: 'Asia/Yerevan',
  AO: 'Africa/Luanda',
  AR: 'America/Buenos_Aires America/Cordoba America/Mendoza America/Jujuy America/Catamarca America/Rosario',
  AT: 'Europe/Vienna',
  AU: 'Antarctica/Macquarie',
  AW: 'America/Aruba',
  AZ: 'Asia/Baku',
  BA: 'Europe/Sarajevo',
  BB: 'America/Barbados',
  BD: 'Asia/Dhaka Asia/Dacca',
  BE: 'Europe/Brussels',
  BF: 'Africa/Ouagadougou',
  BG: 'Europe/Sofia',
  BH: 'Asia/Bahrain',
  BI: 'Africa/Bujumbura',
  BJ: 'Africa/Porto-Novo',
  BM: 'Atlantic/Bermuda',
  BN: 'Asia/Brunei',
  BO: 'America/La_Paz',
  BR:
    'America/Sao_Paulo America/Rio_Branco America/Manaus America/Belem America/Fortaleza America/Recife ' +
    'America/Bahia America/Cuiaba America/Campo_Grande America/Porto_Velho America/Boa_Vista America/Maceio ' +
    'America/Araguaina America/Noronha America/Santarem America/Eirunepe',
  BS: 'America/Nassau',
  BT: 'Asia/Thimphu',
  BW: 'Africa/Gaborone',
  BY: 'Europe/Minsk',
  BZ: 'America/Belize',
  CA:
    'America/Toronto America/Vancouver America/Edmonton America/Winnipeg America/Halifax America/St_Johns ' +
    'America/Regina America/Montreal America/Moncton America/Whitehorse America/Yellowknife America/Iqaluit ' +
    'America/Goose_Bay America/Glace_Bay America/Thunder_Bay America/Nipigon America/Rainy_River ' +
    'America/Atikokan America/Swift_Current America/Cambridge_Bay America/Inuvik America/Dawson ' +
    'America/Dawson_Creek America/Fort_Nelson America/Creston America/Blanc-Sablon America/Rankin_Inlet ' +
    'America/Resolute America/Pangnirtung',
  CD: 'Africa/Kinshasa Africa/Lubumbashi',
  CF: 'Africa/Bangui',
  CG: 'Africa/Brazzaville',
  CH: 'Europe/Zurich',
  CI: 'Africa/Abidjan',
  CL: 'America/Santiago America/Punta_Arenas Pacific/Easter',
  CM: 'Africa/Douala',
  CN: 'Asia/Shanghai Asia/Urumqi Asia/Chongqing Asia/Harbin Asia/Kashgar PRC',
  CO: 'America/Bogota',
  CR: 'America/Costa_Rica',
  CU: 'America/Havana',
  CV: 'Atlantic/Cape_Verde',
  CW: 'America/Curacao',
  CY: 'Asia/Nicosia Europe/Nicosia Asia/Famagusta',
  CZ: 'Europe/Prague',
  DE: 'Europe/Berlin Europe/Busingen',
  DJ: 'Africa/Djibouti',
  DK: 'Europe/Copenhagen',
  DO: 'America/Santo_Domingo',
  DZ: 'Africa/Algiers',
  EC: 'America/Guayaquil Pacific/Galapagos',
  EE: 'Europe/Tallinn',
  EG: 'Africa/Cairo Egypt',
  ER: 'Africa/Asmara',
  ES: 'Europe/Madrid Africa/Ceuta Atlantic/Canary',
  ET: 'Africa/Addis_Ababa',
  FI: 'Europe/Helsinki',
  FJ: 'Pacific/Fiji',
  FO: 'Atlantic/Faroe',
  FR: 'Europe/Paris',
  GA: 'Africa/Libreville',
  GB: 'Europe/London Europe/Belfast GB',
  GE: 'Asia/Tbilisi',
  GG: 'Europe/Guernsey',
  GH: 'Africa/Accra',
  GI: 'Europe/Gibraltar',
  GL: 'America/Nuuk America/Godthab',
  GM: 'Africa/Banjul',
  GN: 'Africa/Conakry',
  GP: 'America/Guadeloupe',
  GQ: 'Africa/Malabo',
  GR: 'Europe/Athens',
  GT: 'America/Guatemala',
  GU: 'Pacific/Guam',
  GY: 'America/Guyana',
  HK: 'Asia/Hong_Kong Hongkong',
  HN: 'America/Tegucigalpa',
  HR: 'Europe/Zagreb',
  HT: 'America/Port-au-Prince',
  HU: 'Europe/Budapest',
  ID: 'Asia/Jakarta Asia/Pontianak Asia/Makassar Asia/Jayapura Asia/Ujung_Pandang',
  IE: 'Europe/Dublin Eire',
  IL: 'Asia/Jerusalem Asia/Tel_Aviv Israel',
  IM: 'Europe/Isle_of_Man',
  IN: 'Asia/Kolkata Asia/Calcutta',
  IQ: 'Asia/Baghdad',
  IR: 'Asia/Tehran Iran',
  IS: 'Atlantic/Reykjavik Iceland',
  IT: 'Europe/Rome',
  JE: 'Europe/Jersey',
  JM: 'America/Jamaica Jamaica',
  JO: 'Asia/Amman',
  JP: 'Asia/Tokyo Japan',
  KE: 'Africa/Nairobi',
  KG: 'Asia/Bishkek',
  KH: 'Asia/Phnom_Penh',
  KP: 'Asia/Pyongyang',
  KR: 'Asia/Seoul ROK',
  KW: 'Asia/Kuwait',
  KY: 'America/Cayman',
  KZ: 'Asia/Almaty Asia/Qyzylorda Asia/Aqtobe Asia/Aqtau Asia/Atyrau Asia/Oral Asia/Qostanay',
  LA: 'Asia/Vientiane',
  LB: 'Asia/Beirut',
  LI: 'Europe/Vaduz',
  LK: 'Asia/Colombo',
  LR: 'Africa/Monrovia',
  LS: 'Africa/Maseru',
  LT: 'Europe/Vilnius',
  LU: 'Europe/Luxembourg',
  LV: 'Europe/Riga',
  LY: 'Africa/Tripoli Libya',
  MA: 'Africa/Casablanca',
  MC: 'Europe/Monaco',
  MD: 'Europe/Chisinau Europe/Tiraspol',
  ME: 'Europe/Podgorica',
  MG: 'Indian/Antananarivo',
  MK: 'Europe/Skopje',
  ML: 'Africa/Bamako',
  MM: 'Asia/Yangon Asia/Rangoon',
  MN: 'Asia/Ulaanbaatar Asia/Ulan_Bator Asia/Hovd Asia/Choibalsan',
  MO: 'Asia/Macau Asia/Macao',
  MQ: 'America/Martinique',
  MT: 'Europe/Malta',
  MU: 'Indian/Mauritius',
  MV: 'Indian/Maldives',
  MW: 'Africa/Blantyre',
  MX:
    'America/Mexico_City America/Cancun America/Merida America/Monterrey America/Matamoros America/Chihuahua ' +
    'America/Ciudad_Juarez America/Ojinaga America/Mazatlan America/Bahia_Banderas America/Hermosillo ' +
    'America/Tijuana',
  MY: 'Asia/Kuala_Lumpur Asia/Kuching',
  MZ: 'Africa/Maputo',
  NA: 'Africa/Windhoek',
  NC: 'Pacific/Noumea',
  NE: 'Africa/Niamey',
  NG: 'Africa/Lagos',
  NI: 'America/Managua',
  NL: 'Europe/Amsterdam',
  NO: 'Europe/Oslo',
  NP: 'Asia/Kathmandu Asia/Katmandu',
  NZ: 'Pacific/Auckland Pacific/Chatham NZ',
  OM: 'Asia/Muscat',
  PA: 'America/Panama',
  PE: 'America/Lima',
  PF: 'Pacific/Tahiti',
  PG: 'Pacific/Port_Moresby',
  PH: 'Asia/Manila',
  PK: 'Asia/Karachi',
  PL: 'Europe/Warsaw Poland',
  PR: 'America/Puerto_Rico',
  PS: 'Asia/Gaza Asia/Hebron',
  PT: 'Europe/Lisbon Atlantic/Madeira Atlantic/Azores Portugal',
  PY: 'America/Asuncion',
  QA: 'Asia/Qatar',
  RE: 'Indian/Reunion',
  RO: 'Europe/Bucharest',
  RS: 'Europe/Belgrade',
  RU:
    'Europe/Moscow Europe/Kaliningrad Europe/Samara Europe/Volgograd Europe/Saratov Europe/Ulyanovsk ' +
    'Europe/Astrakhan Europe/Kirov Asia/Yekaterinburg Asia/Omsk Asia/Novosibirsk Asia/Barnaul Asia/Tomsk ' +
    'Asia/Novokuznetsk Asia/Krasnoyarsk Asia/Irkutsk Asia/Chita Asia/Yakutsk Asia/Khandyga Asia/Vladivostok ' +
    'Asia/Ust-Nera Asia/Magadan Asia/Sakhalin Asia/Srednekolymsk Asia/Kamchatka Asia/Anadyr W-SU',
  RW: 'Africa/Kigali',
  SA: 'Asia/Riyadh',
  SD: 'Africa/Khartoum',
  SE: 'Europe/Stockholm',
  SG: 'Asia/Singapore Singapore',
  SI: 'Europe/Ljubljana',
  SK: 'Europe/Bratislava',
  SL: 'Africa/Freetown',
  SM: 'Europe/San_Marino',
  SN: 'Africa/Dakar',
  SO: 'Africa/Mogadishu',
  SR: 'America/Paramaribo',
  SS: 'Africa/Juba',
  SV: 'America/El_Salvador',
  SY: 'Asia/Damascus',
  TG: 'Africa/Lome',
  TH: 'Asia/Bangkok',
  TJ: 'Asia/Dushanbe',
  TL: 'Asia/Dili',
  TM: 'Asia/Ashgabat',
  TN: 'Africa/Tunis',
  TO: 'Pacific/Tongatapu',
  TR: 'Europe/Istanbul Asia/Istanbul Turkey',
  TT: 'America/Port_of_Spain',
  TW: 'Asia/Taipei ROC',
  TZ: 'Africa/Dar_es_Salaam',
  UA: 'Europe/Kyiv Europe/Kiev Europe/Uzhgorod Europe/Zaporozhye',
  UG: 'Africa/Kampala',
  US:
    'America/New_York America/Chicago America/Denver America/Los_Angeles America/Phoenix America/Anchorage ' +
    'Pacific/Honolulu America/Detroit America/Boise America/Juneau America/Sitka America/Nome America/Adak ' +
    'America/Metlakatla America/Yakutat America/Menominee America/Indianapolis America/Fort_Wayne ' +
    'America/Louisville',
  UY: 'America/Montevideo',
  UZ: 'Asia/Tashkent Asia/Samarkand',
  VA: 'Europe/Vatican',
  VE: 'America/Caracas',
  VN: 'Asia/Ho_Chi_Minh Asia/Saigon',
  WS: 'Pacific/Apia',
  YE: 'Asia/Aden',
  ZA: 'Africa/Johannesburg',
  ZM: 'Africa/Lusaka',
  ZW: 'Africa/Harare',
};

/** Zone families that belong to one country as a whole. */
const PREFIX_COUNTRY: ReadonlyArray<readonly [string, string]> = [
  ['america/argentina/', 'AR'],
  ['america/indiana/', 'US'],
  ['america/kentucky/', 'US'],
  ['america/north_dakota/', 'US'],
  ['australia/', 'AU'],
  ['brazil/', 'BR'],
  ['canada/', 'CA'],
  ['chile/', 'CL'],
  ['mexico/', 'MX'],
  ['us/', 'US'],
];

const TIMEZONE_COUNTRY: ReadonlyMap<string, string> = (() => {
  const map = new Map<string, string>();
  for (const [country, zones] of Object.entries(ZONES_BY_COUNTRY)) {
    for (const zone of zones.split(' ')) {
      if (zone) map.set(zone.toLowerCase(), country);
    }
  }
  return map;
})();

/** Results per distinct input string; bounded so hostile inputs cannot grow it. */
const lookupCache = new Map<string, string | null>();
const LOOKUP_CACHE_MAX = 2048;

/** Country of an IANA timezone name, or `null` when unknown / region-less. */
export function timezoneToCountry(timezone: string | null | undefined): string | null {
  if (!timezone) return null;
  const cached = lookupCache.get(timezone);
  if (cached !== undefined) return cached;
  const key = timezone.trim().toLowerCase();
  let country = TIMEZONE_COUNTRY.get(key) ?? null;
  if (country === null) {
    for (const [prefix, prefixCountry] of PREFIX_COUNTRY) {
      if (key.startsWith(prefix)) {
        country = prefixCountry;
        break;
      }
    }
  }
  if (lookupCache.size < LOOKUP_CACHE_MAX) lookupCache.set(timezone, country);
  return country;
}

const LOCALE_REGION_RE = /^[a-z]{2,3}(?:[-_][a-z]{4})?[-_]([a-z]{2})(?:$|[-_.@])/i;

/** Explicit region subtag of a BCP 47 locale (`pt-BR` -> `BR`), or `null`. */
export function localeToRegion(locale: string | null | undefined): string | null {
  if (!locale) return null;
  const match = LOCALE_REGION_RE.exec(locale.trim());
  return match ? match[1]!.toUpperCase() : null;
}
