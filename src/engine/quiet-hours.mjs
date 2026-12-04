/**
 * Pure deterministic US FCC/TCPA quiet-hours engine (08:00-21:00 recipient local time).
 *
 * Uses built-in Intl.DateTimeFormat IANA timezone resolution with strict fail-closed
 * behavior on invalid inputs, unknown NANP area codes, or ambiguous multi-timezone
 * area codes unless an explicit valid IANA timezone override is provided.
 */

export const QUIET_HOURS_WINDOW = Object.freeze({
  startHour: 8,
  endHourExclusive: 21,
  label: "08:00-21:00 local time"
});

/**
 * Representative US NANP area code to IANA timezone mapping.
 * - Single-element arrays: unambiguous single-timezone area codes.
 * - Multi-element arrays: split-timezone area codes that must fail closed
 *   unless an explicit timezone override is supplied by a verified source.
 */
export const AREA_CODE_TIMEZONES = Object.freeze({
  // Eastern Time (America/New_York)
  "201": Object.freeze(["America/New_York"]), // NJ
  "202": Object.freeze(["America/New_York"]), // DC
  "203": Object.freeze(["America/New_York"]), // CT
  "212": Object.freeze(["America/New_York"]), // NY
  "215": Object.freeze(["America/New_York"]), // PA
  "305": Object.freeze(["America/New_York"]), // FL (Miami)
  "313": Object.freeze(["America/New_York"]), // MI (Detroit)
  "404": Object.freeze(["America/New_York"]), // GA (Atlanta)
  "407": Object.freeze(["America/New_York"]), // FL (Orlando)
  "617": Object.freeze(["America/New_York"]), // MA (Boston)
  "704": Object.freeze(["America/New_York"]), // NC (Charlotte)
  "917": Object.freeze(["America/New_York"]), // NY

  // Central Time (America/Chicago)
  "214": Object.freeze(["America/Chicago"]), // TX (Dallas)
  "312": Object.freeze(["America/Chicago"]), // IL (Chicago)
  "314": Object.freeze(["America/Chicago"]), // MO (St. Louis)
  "414": Object.freeze(["America/Chicago"]), // WI (Milwaukee)
  "504": Object.freeze(["America/Chicago"]), // LA (New Orleans)
  "512": Object.freeze(["America/Chicago"]), // TX (Austin)
  "612": Object.freeze(["America/Chicago"]), // MN (Minneapolis)
  "615": Object.freeze(["America/Chicago"]), // TN (Nashville)
  "713": Object.freeze(["America/Chicago"]), // TX (Houston)

  // Mountain Time with DST (America/Denver)
  "303": Object.freeze(["America/Denver"]), // CO (Denver)
  "307": Object.freeze(["America/Denver"]), // WY
  "406": Object.freeze(["America/Denver"]), // MT
  "505": Object.freeze(["America/Denver"]), // NM (Albuquerque)
  "720": Object.freeze(["America/Denver"]), // CO
  "801": Object.freeze(["America/Denver"]), // UT (Salt Lake City)

  // Mountain Time without DST (America/Phoenix)
  "480": Object.freeze(["America/Phoenix"]), // AZ
  "520": Object.freeze(["America/Phoenix"]), // AZ
  "602": Object.freeze(["America/Phoenix"]), // AZ (Phoenix)
  "623": Object.freeze(["America/Phoenix"]), // AZ

  // Pacific Time (America/Los_Angeles)
  "206": Object.freeze(["America/Los_Angeles"]), // WA (Seattle)
  "213": Object.freeze(["America/Los_Angeles"]), // CA (Los Angeles)
  "310": Object.freeze(["America/Los_Angeles"]), // CA
  "415": Object.freeze(["America/Los_Angeles"]), // CA (San Francisco)
  "503": Object.freeze(["America/Los_Angeles"]), // OR (Portland)
  "619": Object.freeze(["America/Los_Angeles"]), // CA (San Diego)
  "702": Object.freeze(["America/Los_Angeles"]), // NV (Las Vegas)

  // Alaska Time (America/Anchorage)
  "907": Object.freeze(["America/Anchorage"]), // AK

  // Hawaii-Aleutian Standard Time, no DST (Pacific/Honolulu)
  "808": Object.freeze(["Pacific/Honolulu"]), // HI

  // Atlantic Standard Time, no DST (America/Puerto_Rico)
  "787": Object.freeze(["America/Puerto_Rico"]), // PR
  "939": Object.freeze(["America/Puerto_Rico"]), // PR

  // Multi-timezone ambiguous NANP area codes (fail closed without explicit TZ)
  "208": Object.freeze(["America/Boise", "America/Los_Angeles"]), // ID
  "219": Object.freeze(["America/Chicago", "America/Indiana/Indianapolis"]), // IN
  "270": Object.freeze(["America/Chicago", "America/New_York"]), // KY
  "308": Object.freeze(["America/Chicago", "America/Denver"]), // NE
  "423": Object.freeze(["America/New_York", "America/Chicago"]), // TN
  "541": Object.freeze(["America/Los_Angeles", "America/Boise"]), // OR
  "605": Object.freeze(["America/Chicago", "America/Denver"]), // SD
  "701": Object.freeze(["America/Chicago", "America/Denver"]), // ND
  "785": Object.freeze(["America/Chicago", "America/Denver"]), // KS
  "850": Object.freeze(["America/New_York", "America/Chicago"]), // FL panhandle
  "906": Object.freeze(["America/Detroit", "America/Menominee"]), // MI Upper Peninsula
  "915": Object.freeze(["America/Denver", "America/Chicago"]), // TX (El Paso / West)
  "931": Object.freeze(["America/Chicago", "America/New_York"]) // TN
});

const formatterCache = new Map();

function getFormatter(timeZone) {
  let formatter = formatterCache.get(timeZone);
  if (!formatter) {
    formatter = new Intl.DateTimeFormat("en-US", {
      timeZone,
      year: "numeric",
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
      hourCycle: "h23",
      timeZoneName: "shortOffset"
    });
    formatterCache.set(timeZone, formatter);
  }
  return formatter;
}

function isValidIanaTimezone(timeZone) {
  if (typeof timeZone !== "string" || timeZone.trim().length === 0) {
    return false;
  }
  try {
    getFormatter(timeZone);
    return true;
  } catch {
    return false;
  }
}

/**
 * Extracts a 3-digit US NANP area code from a bare 3-digit area code or a
 * 10/11-digit US phone number string. Returns null on invalid input.
 */
export function extractAreaCode(input) {
  if (typeof input !== "string") {
    return null;
  }
  const digits = input.replace(/\D/g, "");
  if (digits.length === 3) {
    return digits;
  }
  if (digits.length === 10) {
    return digits.slice(0, 3);
  }
  if (digits.length === 11 && digits.startsWith("1")) {
    return digits.slice(1, 4);
  }
  return null;
}

function parseTimestamp(timestampIso) {
  if (typeof timestampIso !== "string" || timestampIso.trim().length === 0) {
    return null;
  }
  // Require explicit timezone offset or trailing Z so evaluation never depends on host TZ.
  const hasExplicitZone = /(?:Z|[+-]\d{2}:\d{2})$/i.test(timestampIso.trim());
  if (!hasExplicitZone) {
    return null;
  }
  const date = new Date(timestampIso.trim());
  if (Number.isNaN(date.getTime())) {
    return null;
  }
  return date;
}

function formatLocalParts(date, timeZone) {
  const parts = getFormatter(timeZone).formatToParts(date);
  const map = Object.create(null);
  for (const part of parts) {
    if (part.type !== "literal") {
      map[part.type] = part.value;
    }
  }
  const rawHour = Number.parseInt(map.hour, 10);
  const hour = rawHour === 24 ? 0 : rawHour;
  const minute = Number.parseInt(map.minute, 10);
  const second = Number.parseInt(map.second, 10);
  const localIso = `${map.year}-${map.month}-${map.day}T${String(hour).padStart(2, "0")}:${map.minute}:${map.second}`;
  return {
    hour,
    minute,
    second,
    offset: map.timeZoneName ?? "unknown",
    localIso
  };
}

/**
 * Evaluates US FCC/TCPA quiet hours (08:00:00 inclusive to 21:00:00 exclusive local time).
 *
 * Fail-closed guarantees:
 * - Invalid or naive (timezone-less) timestamp -> allowed: false (INVALID_TIMESTAMP)
 * - Invalid areaCode / phone string -> allowed: false (INVALID_AREA_CODE)
 * - Unmapped area code -> allowed: false (UNKNOWN_AREA_CODE)
 * - Multi-timezone area code without explicit valid timezone override -> allowed: false (AMBIGUOUS_AREA_CODE)
 * - Invalid explicit timezone override -> allowed: false (INVALID_TIMEZONE)
 * - Local hour < 8 or >= 21 -> allowed: false (QUIET_HOURS_BLOCKED)
 */
export function checkQuietHours({ areaCode, phoneNumber, timestampIso, timezone } = {}) {
  const date = parseTimestamp(timestampIso);
  if (!date) {
    return {
      allowed: false,
      reason: "INVALID_TIMESTAMP",
      message: "Timestamp must be a valid ISO-8601 string with explicit UTC Z or offset.",
      window: QUIET_HOURS_WINDOW.label
    };
  }

  let resolvedTimezone = null;
  let resolvedAreaCode = null;
  let resolutionSource = null;

  if (timezone !== undefined && timezone !== null && timezone !== "") {
    if (!isValidIanaTimezone(timezone)) {
      return {
        allowed: false,
        reason: "INVALID_TIMEZONE",
        message: `Unrecognized IANA timezone: ${String(timezone)}`,
        timestampIso: date.toISOString(),
        window: QUIET_HOURS_WINDOW.label
      };
    }
    resolvedTimezone = timezone;
    resolutionSource = "explicit_timezone";
    if (areaCode || phoneNumber) {
      resolvedAreaCode = extractAreaCode(String(areaCode ?? phoneNumber));
    }
  } else {
    const rawTarget = areaCode ?? phoneNumber;
    resolvedAreaCode = extractAreaCode(rawTarget);
    if (!resolvedAreaCode) {
      return {
        allowed: false,
        reason: "INVALID_AREA_CODE",
        message: "Provide a valid 3-digit NANP area code or 10/11-digit US phone number.",
        timestampIso: date.toISOString(),
        window: QUIET_HOURS_WINDOW.label
      };
    }

    const candidates = AREA_CODE_TIMEZONES[resolvedAreaCode];
    if (!candidates) {
      return {
        allowed: false,
        reason: "UNKNOWN_AREA_CODE",
        areaCode: resolvedAreaCode,
        message: `Area code ${resolvedAreaCode} is not in the deterministic NANP table (fail-closed).`,
        timestampIso: date.toISOString(),
        window: QUIET_HOURS_WINDOW.label
      };
    }

    if (candidates.length > 1) {
      return {
        allowed: false,
        reason: "AMBIGUOUS_AREA_CODE",
        areaCode: resolvedAreaCode,
        candidateTimezones: [...candidates],
        message: `Area code ${resolvedAreaCode} spans multiple timezones (${candidates.join(", ")}); fail-closed without verified timezone.`,
        timestampIso: date.toISOString(),
        window: QUIET_HOURS_WINDOW.label
      };
    }

    resolvedTimezone = candidates[0];
    resolutionSource = "nanp_area_code";
  }

  const local = formatLocalParts(date, resolvedTimezone);
  const withinAllowedWindow =
    local.hour >= QUIET_HOURS_WINDOW.startHour &&
    local.hour < QUIET_HOURS_WINDOW.endHourExclusive;

  return {
    allowed: withinAllowedWindow,
    reason: withinAllowedWindow ? "ALLOWED_CALLING_WINDOW" : "QUIET_HOURS_BLOCKED",
    areaCode: resolvedAreaCode,
    timezone: resolvedTimezone,
    resolutionSource,
    timestampIso: date.toISOString(),
    localTime: local.localIso,
    localOffset: local.offset,
    localHour: local.hour,
    localMinute: local.minute,
    localSecond: local.second,
    window: QUIET_HOURS_WINDOW.label
  };
}
