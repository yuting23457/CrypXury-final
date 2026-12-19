using System;

namespace CrypTool.Plugins.TLSShared
{
    public static class TLSHandshakeEncoding
    {
        public const int HeaderLength = 4;

        public static byte[] BuildHandshakeMessage(byte handshakeType, byte[] body)
        {
            byte[] safeBody = TLSBinary.CopyOrEmpty(body);

            return TLSBinary.Concat(
                new[] { handshakeType },
                TLSBinary.WriteUInt24(safeBody.Length),
                safeBody);
        }

        public static bool TryParseHandshakeMessage(
            byte[] message,
            out byte handshakeType,
            out byte[] body)
        {
            handshakeType = 0;
            body = new byte[0];

            if (message == null || message.Length < HeaderLength)
            {
                return false;
            }

            int bodyLength = TLSBinary.ReadUInt24(message, 1);
            if (message.Length != HeaderLength + bodyLength)
            {
                return false;
            }

            handshakeType = message[0];
            body = new byte[bodyLength];
            Buffer.BlockCopy(message, HeaderLength, body, 0, bodyLength);
            return true;
        }

        public static bool IsCompleteHandshakeMessage(byte[] message)
        {
            byte ignoredType;
            byte[] ignoredBody;

            return TryParseHandshakeMessage(
                message,
                out ignoredType,
                out ignoredBody);
        }
    }
}
