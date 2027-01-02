"""ASGI middleware for limiting incoming HTTP request bodies."""

from typing import Any

from tools.writeup_input import MAX_WRITEUP_SIZE_BYTES


class RequestBodyLimitMiddleware:
    """Reject HTTP requests whose body exceeds the configured size limit."""

    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: dict, receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        headers = dict(scope.get("headers", []))
        content_length = headers.get(b"content-length")

        if content_length is not None:
            try:
                declared_size = int(content_length)
            except ValueError:
                await self._reject(send, status_code=400)
                return

            if declared_size < 0:
                await self._reject(send, status_code=400)
                return

            if declared_size > MAX_WRITEUP_SIZE_BYTES:
                await self._reject(send)
                return

        messages = []
        body_size = 0

        while True:
            message = await receive()

            if message["type"] == "http.disconnect":
                return

            messages.append(message)
            body_size += len(message.get("body", b""))

            if body_size > MAX_WRITEUP_SIZE_BYTES:
                await self._reject(send)
                return

            if not message.get("more_body", False):
                break

        message_index = 0

        async def replay_receive() -> dict:
            nonlocal message_index

            if message_index < len(messages):
                message = messages[message_index]
                message_index += 1
                return message

            return {"type": "http.disconnect"}

        await self.app(scope, replay_receive, send)

    @staticmethod
    async def _reject(send: Any, status_code: int = 413) -> None:
         body = (
             f'{{"detail":"Request body exceeds maximum input size '
             f'of {MAX_WRITEUP_SIZE_BYTES} bytes"}}'
             if status_code == 413
             else '{"detail":"Invalid Content-Length header"}'
         ).encode("utf-8")

         await send(
             {
                 "type": "http.response.start",
                 "status": status_code,
                 "headers": [
                     (b"content-type", b"application/json"),
                     (b"content-length", str(len(body)).encode("ascii")),
                 ],
              }
         )
         await send({"type": "http.response.body", "body": body})
