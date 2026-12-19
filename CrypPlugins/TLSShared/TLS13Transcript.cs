using System;
using System.Collections.Generic;

namespace CrypTool.Plugins.TLSShared
{
    public class TLS13Transcript
    {
        private readonly List<byte> transcriptBytes =
            new List<byte>();

        private readonly TLS13HashAlgorithm hashAlgorithm;

        public TLS13Transcript()
            : this(TLS13HashAlgorithm.Sha256)
        {
        }

        public TLS13Transcript(TLS13HashAlgorithm hashAlgorithm)
        {
            this.hashAlgorithm = hashAlgorithm;
        }

        public void Reset()
        {
            transcriptBytes.Clear();
        }

        public void AppendHandshakeMessage(byte[] serializedHandshakeMessage)
        {
            if (!TLSHandshakeEncoding.IsCompleteHandshakeMessage(serializedHandshakeMessage))
            {
                throw new ArgumentException(
                    "Transcript input must be one complete serialized TLS Handshake message.",
                    "serializedHandshakeMessage");
            }

            byte[] copy = TLSBinary.CopyOrEmpty(serializedHandshakeMessage);
            transcriptBytes.AddRange(copy);
        }

        public byte[] GetBytes()
        {
            return transcriptBytes.ToArray();
        }

        public byte[] ComputeHash()
        {
            return TLS13Crypto.Hash(
                GetBytes(),
                hashAlgorithm);
        }
    }
}
