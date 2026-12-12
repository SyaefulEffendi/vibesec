const WIB_TIMEZONE = 'Asia/Jakarta';

/**
 * Mengembalikan tanggal hari ini dalam zona waktu WIB (Asia/Jakarta)
 * dengan format YYYY-MM-DD dan Date UTC midnight agar cocok disimpan ke @db.Date MySQL.
 */
export function getTodayWibDateString(now = new Date()) {
  const formatter = new Intl.DateTimeFormat('en-CA', {
    timeZone: WIB_TIMEZONE,
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
  });
  return formatter.format(now); // YYYY-MM-DD
}

export function getTodayWibDbDate(now = new Date()) {
  const ymd = getTodayWibDateString(now);
  return new Date(`${ymd}T00:00:00.000Z`);
}

export function formatDbDateToYmd(dbDate) {
  if (!dbDate) return null;
  const d = new Date(dbDate);
  if (Number.isNaN(d.getTime())) return null;
  return d.toISOString().slice(0, 10);
}
