/**
 * Validasi kekuatan password sesuai Figma Frame 10 (Buat Password) & Frame 22 (Password Baru):
 * - Wajib: minimal 8 karakter, ada huruf besar, ada huruf kecil, ada angka
 * - Opsional: simbol untuk tingkat kekuatan "sangat_kuat"
 */
export function validatePasswordStrength(password) {
  if (typeof password !== 'string') {
    return {
      valid: false,
      message: 'Password wajib diisi.',
      checks: { minLength: false, hasUpper: false, hasLower: false, hasNumber: false, hasSymbol: false },
      strength: 'lemah',
    };
  }

  if (password.length > 128) {
    return {
      valid: false,
      message: 'Password maksimal 128 karakter.',
      checks: { minLength: false, hasUpper: false, hasLower: false, hasNumber: false, hasSymbol: false },
      strength: 'lemah',
    };
  }

  const checks = {
    minLength: password.length >= 8,
    hasUpper: /[A-Z]/.test(password),
    hasLower: /[a-z]/.test(password),
    hasNumber: /[0-9]/.test(password),
    hasSymbol: /[^A-Za-z0-9]/.test(password),
  };

  if (!checks.minLength) {
    return {
      valid: false,
      message: 'Password harus terdiri dari minimal 8 karakter.',
      checks,
      strength: 'lemah',
    };
  }

  if (!checks.hasUpper || !checks.hasLower) {
    return {
      valid: false,
      message: 'Password harus mengandung kombinasi huruf besar dan huruf kecil.',
      checks,
      strength: 'sedang',
    };
  }

  if (!checks.hasNumber) {
    return {
      valid: false,
      message: 'Password harus mengandung minimal 1 angka.',
      checks,
      strength: 'sedang',
    };
  }

  return {
    valid: true,
    message: checks.hasSymbol ? 'Password sangat kuat.' : 'Password cukup kuat.',
    checks,
    strength: checks.hasSymbol ? 'sangat_kuat' : 'cukup_kuat',
  };
}
