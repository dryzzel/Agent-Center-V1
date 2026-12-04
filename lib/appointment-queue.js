// One queue for all appointment reads in this Agent Center process.
export class AppointmentQueue {
  #active = 0;
  #waiting = [];

  async run(lookup, report, signal) {
    signal.throwIfAborted();
    if (this.#active < 5) {
      this.#active++;
    } else {
      // A finishing lookup hands its occupied slot directly to the next waiter.
      await new Promise((resolve, reject) => {
        const cancel = () => {
          const index = this.#waiting.indexOf(job);
          this.#waiting.splice(index, 1);
          reject(signal.reason);
          this.#reportPositions(index);
        };
        const job = { report, start: () => {
          signal.removeEventListener('abort', cancel);
          resolve();
        } };
        this.#waiting.push(job);
        signal.addEventListener('abort', cancel, { once: true });
        report({ type: 'queued', position: this.#waiting.length });
      });
    }
    try {
      signal.throwIfAborted();
      report({ type: 'loading' });
      return await lookup();
    } finally {
      const next = this.#waiting.shift();
      if (next) {
        next.start();
        this.#reportPositions();
      } else {
        this.#active--;
      }
    }
  }

  #reportPositions(start = 0) {
    for (let i = start; i < this.#waiting.length; i++) {
      this.#waiting[i].report({ type: 'queued', position: i + 1 });
    }
  }
}
