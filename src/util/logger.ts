export type LogLevel = 'debug' | 'info' | 'warn' | 'error';

const LEVELS: Record<LogLevel, number> = {
  debug: 10,
  info: 20,
  warn: 30,
  error: 40,
};

const SENSITIVE_KEY = /authorization|cookie|token|secret|code|verifier|password/i;

function redact(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map(redact);
  }
  if (value !== null && typeof value === 'object') {
    return Object.fromEntries(
      Object.entries(value as Record<string, unknown>).map(([key, item]) => [
        key,
        SENSITIVE_KEY.test(key) ? '[REDACTED]' : redact(item),
      ]),
    );
  }
  return value;
}

export class Logger {
  public constructor(private readonly minimumLevel: LogLevel = 'info') {}

  public debug(message: string, data?: Record<string, unknown>): void {
    this.write('debug', message, data);
  }

  public info(message: string, data?: Record<string, unknown>): void {
    this.write('info', message, data);
  }

  public warn(message: string, data?: Record<string, unknown>): void {
    this.write('warn', message, data);
  }

  public error(message: string, data?: Record<string, unknown>): void {
    this.write('error', message, data);
  }

  private write(level: LogLevel, message: string, data?: Record<string, unknown>): void {
    if (LEVELS[level] < LEVELS[this.minimumLevel]) {
      return;
    }
    const line = {
      timestamp: new Date().toISOString(),
      level,
      message,
      ...(data === undefined ? {} : { data: redact(data) }),
    };
    // stderr is mandatory for stdio MCP servers; stdout is reserved for JSON-RPC.
    process.stderr.write(`${JSON.stringify(line)}\n`);
  }
}
