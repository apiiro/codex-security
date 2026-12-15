import { CodexSecurityError } from "./errors.js";
import type {
  ExternalFindings,
  ExternalSourceRepository,
} from "./external-findings.js";
import {
  repositoryUrlKey,
  validateExternalEvidence,
} from "./external-import-contract.js";
import { asRecord, isRecord } from "./record.js";
import {
  array,
  normalizeRecords,
  readScannerJson,
  record,
  relativePath,
  requiredText,
  scannerSeverity,
  strings,
  text,
} from "./scanner-import.js";
import { declaredScannerRepositoryUrl } from "./scanner-repository-url.js";

export const apiiroReportFormat = "apiiro-risks/v1";

type Risk = Record<string, unknown>;

/** A saved page, the pages of one export, or the risks themselves. */
function reportRisks(input: unknown): unknown[] {
  if (Array.isArray(input))
    return input.flatMap((entry) =>
      isRecord(entry) && entry["items"] !== undefined
        ? array(entry["items"], "Apiiro risks page")
        : [entry],
    );
  const page = record(input, "Apiiro report");
  if (page["items"] === undefined)
    throw new CodexSecurityError(
      "Expected Apiiro risks JSON: a page with items, an array of pages, or an array of risks.",
    );
  return array(page["items"], "Apiiro risks");
}

function riskRepository(risk: Risk) {
  return asRecord(asRecord(risk["entity"])?.["details"]);
}

/**
 * Secret previews stay in Apiiro: retain the record without its censored lines
 * and without the digest of the secret value.
 */
function retainedRisk(risk: Risk): Risk {
  const copy = structuredClone(risk);
  delete copy["previewLines"];
  delete copy["secretDigest"];
  for (const field of ["appearances", "changeLog"])
    for (const entry of Array.isArray(copy[field]) ? copy[field] : [])
      if (isRecord(entry)) delete entry["censoredLines"];
  return copy;
}

/**
 * OSS license risks and OSS risks without a vulnerability are left out of the
 * import instead of being reported as exclusions. The report counts them by
 * reason; malicious packages, which have a malware list and no vulnerability,
 * are counted apart.
 */
function skipReason(risk: Risk) {
  if (risk["dependencyName"] === undefined) return null;
  if (risk["riskCategory"] === "OSS licenses") return "license_risks";
  if (Array.isArray(risk["vulnerabilities"]) && risk["vulnerabilities"].length)
    return null;
  return Array.isArray(risk["malware"]) && risk["malware"].length
    ? "malicious_packages"
    : "without_vulnerabilities";
}

function unique(values: string[]) {
  return [...new Set(values)];
}

/** `CWE-79: Improper Neutralization...` and `cwe-79` both name CWE-79. */
function weaknessId(value: string, exact = false) {
  return (exact ? /^CWE-\d+$/iu : /^CWE-\d+/iu)
    .exec(value.trim())?.[0]
    .toUpperCase();
}

function sastEvidence(risk: Risk) {
  return {
    // The issue title is nullable; ruleName is the policy that raised the risk.
    title:
      text(risk["issueTitle"]) ??
      text(risk["findingName"]) ??
      requiredText(risk["ruleName"], "Apiiro SAST issue title"),
    description: text(risk["description"]),
    details: {
      kind: "sast",
      scanner_verdict: text(risk["triageResult"]),
      weakness_ids: unique(
        strings(risk["cweIdentifiers"]).flatMap(
          (value) => weaknessId(value) ?? [],
        ),
      ),
      remediation_instructions: text(risk["remediationInfo"]),
    },
  };
}

function ossEvidence(risk: Risk, manifestPath: string | null) {
  const vulnerabilities = array(
    risk["vulnerabilities"] ?? [],
    "Apiiro OSS vulnerabilities",
  ).map((entry) => record(entry, "Apiiro OSS vulnerability"));
  // The dependency is reported as "name: version"; Maven names contain colons.
  const dependency = requiredText(
    risk["dependencyName"],
    "Apiiro dependency name",
  );
  const split = dependency.lastIndexOf(": ");
  const name = split < 0 ? dependency : dependency.slice(0, split);
  const version = split < 0 ? null : text(dependency.slice(split + 2));
  // Identifiers mix CVE, GHSA and CWE; a vulnerability's `id` is its title.
  const identifiers = vulnerabilities.map((vulnerability) =>
    strings(vulnerability["identifiers"]),
  );
  const advisories = identifiers.map((ids) =>
    ids.filter((id) => !weaknessId(id, true)),
  );
  const count = vulnerabilities.length;
  const onlyTitle = count === 1 ? text(vulnerabilities[0]!["id"]) : null;
  const summary = vulnerabilities
    .map((vulnerability, index) => {
      const ids = advisories[index]!.join(", ");
      return `- ${text(vulnerability["id"]) ?? "Vulnerability"}${ids ? ` (${ids})` : ""}`;
    })
    .join("\n");
  return {
    title: `${[name, version].filter(Boolean).join(" ")}: ${
      onlyTitle ??
      `${count} ${count === 1 ? "vulnerability" : "vulnerabilities"}`
    }`,
    description: [text(risk["description"]), summary]
      .filter(Boolean)
      .join("\n\n"),
    advisory_ids: unique(advisories.flat()),
    packages: [
      {
        name,
        installed_version: version,
        manifest_path: manifestPath,
        fixed_versions: unique(
          vulnerabilities.flatMap(
            (vulnerability) => text(vulnerability["nearestFixedVersion"]) ?? [],
          ),
        ),
      },
    ],
    details: {
      kind: "advisory",
      advisory: { source: "repository" },
      weakness_ids: unique(
        vulnerabilities.flatMap((vulnerability, index) =>
          [
            ...identifiers[index]!,
            ...strings(vulnerability["cweIdentifiers"]),
          ].flatMap((id) => weaknessId(id, true) ?? []),
        ),
      ),
    },
  };
}

function secretEvidence(risk: Risk) {
  return {
    title:
      text(risk["findingName"]) ??
      requiredText(risk["secretTypeDescription"], "Apiiro secret type"),
    code_revision: text(risk["commitSha"]),
    details: {
      kind: "secret",
      secret: {
        type: text(risk["secretType"]),
        validation_status: text(risk["validity"]),
      },
    },
  };
}

function riskEvidence(risk: Risk) {
  const repository = riskRepository(risk);
  const repositoryUrl = text(repository?.["url"]);
  if (!repositoryUrl) throw new Error("Apiiro risk has no repository URL.");
  // The key names the monitored branch that the source key is bound to.
  if (!text(repository?.["key"]))
    throw new Error("Apiiro risk has no repository key.");
  const sourceCode = asRecord(risk["sourceCode"]);
  // Third-party scanner paths can start with a slash and still be repository-relative.
  const path = relativePath(
    text(sourceCode?.["filePath"])?.replace(/^\//u, ""),
  );
  const line = sourceCode?.["lineNumber"];
  const category =
    risk["secretType"] !== undefined
      ? secretEvidence(risk)
      : risk["dependencyName"] !== undefined
        ? ossEvidence(risk, path)
        : // Other risks share the SAST category; the triage result is SAST-only.
          risk["issueTitle"] !== undefined ||
            (risk["riskCategory"] === "SAST findings" &&
              risk["triageResult"] !== undefined)
          ? sastEvidence(risk)
          : null;
  if (!category)
    throw new Error(
      "Unsupported Apiiro risk; export SAST, OSS or secrets risks.",
    );
  const scanners = (
    Array.isArray(risk["source"]) ? risk["source"] : []
  ).flatMap((source) => text(asRecord(source)?.["name"]) ?? []);
  return validateExternalEvidence(
    {
      severity: scannerSeverity(text(risk["riskLevel"])?.toLowerCase()),
      url: text(risk["apiiroRiskUrl"]),
      // Apiiro reports line 0 when it has no line for the risk.
      locations: path
        ? [
            {
              path,
              ...(Number.isInteger(line) && Number(line) > 0 && { line }),
            },
          ]
        : [],
      branch: text(repository?.["branchName"]),
      ...category,
      source_data: { format: apiiroReportFormat, risk: retainedRisk(risk) },
      details: {
        repository: {
          url: repositoryUrl,
          id: text(repository?.["key"]),
          name: text(repository?.["name"]),
        },
        source_status: text(risk["riskStatus"]),
        // A risk can be reported by several scanners, such as Apiiro and a third party.
        scanner_origin: unique(scanners).join(", ") || null,
        rule: { name: text(risk["ruleName"]) },
        ...category.details,
      },
    },
    "local",
  );
}

/** Read saved Apiiro SAST, OSS or secrets risk pages for one repository. */
export async function readApiiroFindings(
  path: string,
  sourceRepositoryUrl: string,
): Promise<ExternalFindings> {
  const repositoryUrl = declaredScannerRepositoryUrl(
    sourceRepositoryUrl,
    "Apiiro",
    "local",
  );
  const skipped = {
    false_positives: 0,
    license_risks: 0,
    malicious_packages: 0,
    without_vulnerabilities: 0,
  };
  const exported = reportRisks(await readScannerJson(path)).map((risk) =>
    record(risk, "Apiiro risk"),
  );
  // Apiiro keeps one repository key per monitored branch of a clone URL.
  const keys = new Set<string>();
  for (const risk of exported) {
    const repository = riskRepository(risk);
    const url = text(repository?.["url"]);
    const key = text(repository?.["key"]);
    if (key) keys.add(key);
    if (
      (url && repositoryUrlKey(url) !== repositoryUrlKey(repositoryUrl)) ||
      keys.size > 1
    )
      throw new CodexSecurityError(
        "Apiiro risks must belong to --source-repository-url and one monitored repository. Export one repository per file with filters[RepositoryID].",
      );
  }
  const [repositoryKey = null] = keys;
  const risks = exported.filter((risk) => {
    const reason = skipReason(risk);
    if (reason) skipped[reason] += 1;
    return !reason;
  });
  return normalizeRecords(
    risks,
    riskEvidence,
    (risk) => requiredText(risk["id"], "Apiiro risk ID"),
    "local",
    {
      report: {
        format: apiiroReportFormat,
        repositoryUrl,
        repositoryKey,
        skipped,
        skippedFalsePositiveIds: [],
      },
    },
  );
}

/**
 * AI-triaged false positives stay out of a local import unless the risk is
 * already saved: a saved risk is updated, so it does not keep a stale verdict.
 * The report counts the ones left out and lists their IDs.
 */
export async function apiiroSavedFalsePositives<T extends ExternalFindings>(
  input: T,
  savedIds: (sourceFindingIds: string[]) => Promise<ReadonlySet<string>>,
): Promise<T> {
  const falsePositives = input.findings.filter(
    ({ evidence }) => evidence.details?.scanner_verdict === "FalsePositive",
  );
  if (!falsePositives.length) return input;
  const saved = await savedIds(
    falsePositives.map((row) => row.source_finding_id),
  );
  const hidden = new Set(
    falsePositives.filter((row) => !saved.has(row.source_finding_id)),
  );
  if (!hidden.size) return input;
  const skipped = asRecord(input.report?.["skipped"]);
  return {
    ...input,
    read: input.read - hidden.size,
    findings: input.findings.filter((row) => !hidden.has(row)),
    report: {
      ...input.report,
      skipped: {
        ...skipped,
        false_positives:
          Number(skipped?.["false_positives"] ?? 0) + hidden.size,
      },
      skippedFalsePositiveIds: [
        ...strings(input.report?.["skippedFalsePositiveIds"]),
        ...[...hidden].map((row) => row.source_finding_id),
      ],
    },
  };
}

/** Keep normalized reimports bound to their native risk and declared repository. */
export function apiiroSourceRepository(
  input: ExternalFindings,
  declared: string | undefined,
  references: readonly ExternalSourceRepository[],
  sourceKey: string,
): ExternalSourceRepository {
  const url = declaredScannerRepositoryUrl(declared, "Apiiro", "local");
  if (input.report?.["format"] !== apiiroReportFormat)
    throw new CodexSecurityError(
      "Apiiro imports require a report from the apiiro reader.",
    );
  // Saved findings are keyed by source key and risk ID, so a source key shared
  // by two monitored branches of one clone URL would mix their risks.
  const repositoryKey = text(input.report["repositoryKey"]);
  if (
    repositoryKey &&
    sourceKey !== repositoryKey &&
    !sourceKey.endsWith(`/${repositoryKey}`)
  )
    throw new CodexSecurityError(
      "The Apiiro source key must end with the exported repository key, such as apiiro/REPOSITORY_KEY.",
    );
  const sameRepository = (claim: unknown) =>
    repositoryUrlKey(declaredScannerRepositoryUrl(claim, "Apiiro", "local")) ===
    repositoryUrlKey(url);
  if (
    ![input.report["repositoryUrl"], ...references.map((ref) => ref.url)].every(
      sameRepository,
    )
  )
    throw new CodexSecurityError(
      "Apiiro repository URL does not match --source-repository-url.",
    );
  for (const { source_finding_id, evidence } of input.findings) {
    validateExternalEvidence(evidence, "local");
    const data = evidence.source_data;
    const risk = record(data?.["risk"], "Apiiro retained risk");
    if (
      data?.["format"] !== apiiroReportFormat ||
      risk["id"] !== source_finding_id ||
      !sameRepository(evidence.details?.repository?.url) ||
      !sameRepository(riskRepository(risk)?.["url"]) ||
      !repositoryKey ||
      text(riskRepository(risk)?.["key"]) !== repositoryKey
    )
      throw new CodexSecurityError(
        "Apiiro findings must retain their native identity and repository.",
      );
    if (JSON.stringify(retainedRisk(risk)) !== JSON.stringify(risk))
      throw new CodexSecurityError(
        "Apiiro findings must not retain secret previews, censored lines or digests.",
      );
  }
  return { url };
}
