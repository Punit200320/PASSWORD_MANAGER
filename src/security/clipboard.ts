/**
 * Clipboard security helper.
 * In a real desktop integration this would copy to the OS clipboard and then
 * clear it after a short delay (defends against shoulder-surfing / open
 * clipboard viewers). Here we provide the timing logic and a mock interface so
 * it can be wired to any clipboard backend.
 */
export interface ClipboardBackend {
  write(text: string): Promise<void>;
  clear(): Promise<void>;
}

/** No-op backend (prevents accidental clipboard leaks when not wired). */
export const NoopClipboard: ClipboardBackend = {
  async write() {},
  async clear() {},
};

/** Copies then auto-clears after the configured delay. */
export class TimedClipboard {
  private timer?: NodeJS.Timeout;

  constructor(
    private readonly backend: ClipboardBackend = NoopClipboard,
    private readonly clearAfterMs = 30_000,
  ) {}

  async copy(text: string): Promise<void> {
    this.cancel();
    await this.backend.write(text);
    this.timer = setTimeout(() => {
      void this.backend.clear();
    }, this.clearAfterMs);
    if (this.timer.unref) this.timer.unref();
  }

  cancel(): void {
    if (this.timer) clearTimeout(this.timer);
  }
}
