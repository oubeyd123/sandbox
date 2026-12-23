"""Passes new events to every open dashboard WebSocket, per analysis."""

import asyncio
from collections import defaultdict


class Broadcaster:
    def __init__(self):
        self._queues = defaultdict(set)

    def subscribe(self, analysis_id):
        queue = asyncio.Queue(maxsize=1000)
        self._queues[analysis_id].add(queue)
        return queue

    def unsubscribe(self, analysis_id, queue):
        self._queues[analysis_id].discard(queue)

    def publish(self, analysis_id, message):
        for queue in list(self._queues[analysis_id]):
            try:
                queue.put_nowait(message)
            except asyncio.QueueFull:  # a stuck browser tab: stop feeding it
                self.unsubscribe(analysis_id, queue)
