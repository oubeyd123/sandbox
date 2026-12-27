"""Passes new events to every open dashboard WebSocket, per analysis."""

import asyncio
from collections import defaultdict


class Broadcaster:
    def __init__(self):
        self._queues = defaultdict(dict)  # analysis id → {queue: the event loop that reads it}

    def subscribe(self, analysis_id):
        queue = asyncio.Queue(maxsize=1000)
        self._queues[analysis_id][queue] = asyncio.get_running_loop()
        return queue

    def unsubscribe(self, analysis_id, queue):
        self._queues[analysis_id].pop(queue, None)

    def publish(self, analysis_id, message):
        """Callable from any thread: the receiver and the agent API do not run on the event loop."""
        for queue, loop in list(self._queues[analysis_id].items()):
            try:
                loop.call_soon_threadsafe(self._put, analysis_id, queue, message)
            except RuntimeError:  # that loop has ended
                self.unsubscribe(analysis_id, queue)

    def _put(self, analysis_id, queue, message):
        try:
            queue.put_nowait(message)
        except asyncio.QueueFull:  # a stuck browser tab: stop feeding it
            self.unsubscribe(analysis_id, queue)
