// The assets API returns newest first, including a row-id tie breaker.
export const PROFILE_LABEL = "personal-profile.json";
export const GROUPS = ["A+", "A-", "B+", "B-", "AB+", "AB-", "O+", "O-"];
export const blankProfile = () => ({ name: "", address: "", phone: "", blood_group: "" });

export function sharingFiles(files, pk) {
  const mine = files.filter(file => file.ownerPk === pk);
  const latest = mine.find(file => file.label === PROFILE_LABEL);
  const others = mine.filter(file => file.label !== PROFILE_LABEL);
  return latest ? [latest, ...others] : others;
}

export function fileTitle(file) {
  const title = file.label === PROFILE_LABEL ? "My profile" : file.label;
  return title + " · " + new Date(file.createdAt).toLocaleString();
}

export function cleanProfile(input) {
  if (!input || typeof input !== "object" || Array.isArray(input)) throw new Error("Invalid profile.");
  const output = {};
  for (const [key, value] of Object.entries(input)) {
    if (!Object.hasOwn(blankProfile(), key) || typeof value !== "string") {
      throw new Error("This file does not match the profile form.");
    }
    if (value.trim()) output[key] = value.trim();
  }
  if (!Object.keys(output).length) throw new Error("Fill in at least one field.");
  if (output.name?.length > 120) throw new Error("Keep the name within 120 characters.");
  if (output.address?.length > 500) throw new Error("Keep the address within 500 characters.");
  if (output.phone) {
    const digits = output.phone.replace(/[ ()-]/g, "");
    if (output.phone.length > 30 || !/^\+?[0-9]{7,15}$/.test(digits)) {
      throw new Error("Enter 7–15 phone digits, optionally with a country code.");
    }
  }
  if (output.blood_group && !GROUPS.includes(output.blood_group)) throw new Error("Unknown blood group.");
  return output;
}
