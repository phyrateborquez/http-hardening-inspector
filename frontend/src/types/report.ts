export type Severity = 'high' | 'medium' | 'low' | 'info';
export type Grade = 'A+' | 'A' | 'B' | 'C' | 'D' | 'F';

export interface Finding {
  header: string;
  present: boolean;
  value: string;
  severity: Severity;
  score: number;
  max: number;
  issues: string[];
  recommendation: string;
}

export interface Remediation {
  cloudflare: string;
  htaccess: string;
}

export interface Report {
  url: string;
  finalUrl: string;
  redirects: string[];
  score: number;
  grade: Grade;
  findings: Finding[];
  remediation: Remediation;
}

export type ErrorCode =
  | 'invalid_url'
  | 'blocked_target'
  | 'rate_limited'
  | 'upstream_error'
  | 'timeout'
  | 'invalid_request'
  | 'unsupported_media_type'
  | 'payload_too_large'
  | 'method_not_allowed'
  | 'internal_error';

export interface ApiError {
  error: ErrorCode;
}
