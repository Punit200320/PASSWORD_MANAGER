import { randomUUID } from "node:crypto";

/**
 * Session manager with inactivity-based auto-lock.
 * Tracks last-activity time; locks the vault after `timeoutMs` of inactivity.
 */
export class Session {
  private lastActive: number;
  private locked = false;
  private lockTimer?: NodeJS.Timeout;
  readonly sessionId: string = randomUUID();
  readonly startedAt: number;

  constructor(private readonly timeoutMs: number) {
    this.startedAt = Date.now();
    this.lastActive = Date.now();
  }

  /** Notify activity; resets the auto-lock countdown. */
  touch(): void {
    if (this.locked) return;
    this.lastActive = Date.now();
    if (this.lockTimer) clearTimeout(this.lockTimer);
    this.lockTimer = setTimeout(() => this.lock(), this.timeoutMs);
    if (this.lockTimer.unref) this.lockTimer.unref();
  }

  /** Lock immediately (e.g. `vaultshield lock`). */
  lock(): void {
    this.locked = true;
    if (this.lockTimer) clearTimeout(this.lockTimer);
  }

  isLocked(): boolean {
    return this.locked;
  }

  get idleMs(): number {
    return Date.now() - this.lastActive;
  }
}
