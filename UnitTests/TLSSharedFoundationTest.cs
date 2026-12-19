using CrypTool.Plugins.TLSShared;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using System.Security.Cryptography;
using System.Text;

namespace UnitTests
{
    [TestClass]
    public class TLSSharedFoundationTest
    {
        [TestMethod]
        public void UInt16EncodingDecodingUsesBigEndian()
        {
            byte[] encoded = TLSBinary.WriteUInt16(0x1234);

            CollectionAssert.AreEqual(
                new byte[] { 0x12, 0x34 },
                encoded);
            Assert.AreEqual(0x1234, TLSBinary.ReadUInt16(encoded, 0));
        }

        [TestMethod]
        public void UInt24EncodingDecodingUsesBigEndian()
        {
            byte[] encoded = TLSBinary.WriteUInt24(0x010203);

            CollectionAssert.AreEqual(
                new byte[] { 0x01, 0x02, 0x03 },
                encoded);
            Assert.AreEqual(0x010203, TLSBinary.ReadUInt24(encoded, 0));
        }

        [TestMethod]
        public void HandshakeFramingUsesTypeAndUInt24Length()
        {
            byte[] body = new byte[] { 0xAA, 0xBB, 0xCC };
            byte[] message = TLSHandshakeEncoding.BuildHandshakeMessage(
                TLS13Constants.HandshakeTypeClientHello,
                body);

            CollectionAssert.AreEqual(
                new byte[] { 0x01, 0x00, 0x00, 0x03, 0xAA, 0xBB, 0xCC },
                message);

            byte handshakeType;
            byte[] parsedBody;
            Assert.IsTrue(
                TLSHandshakeEncoding.TryParseHandshakeMessage(
                    message,
                    out handshakeType,
                    out parsedBody));
            Assert.AreEqual(TLS13Constants.HandshakeTypeClientHello, handshakeType);
            CollectionAssert.AreEqual(body, parsedBody);
        }

        [TestMethod]
        public void TranscriptHashEqualsDirectSha256OverSerializedMessages()
        {
            byte[] clientHello = TLSHandshakeEncoding.BuildHandshakeMessage(
                TLS13Constants.HandshakeTypeClientHello,
                new byte[] { 0x01, 0x02 });
            byte[] serverHello = TLSHandshakeEncoding.BuildHandshakeMessage(
                TLS13Constants.HandshakeTypeServerHello,
                new byte[] { 0x03, 0x04, 0x05 });

            TLS13Transcript transcript = new TLS13Transcript();
            transcript.AppendHandshakeMessage(clientHello);
            transcript.AppendHandshakeMessage(serverHello);

            byte[] expected;
            using (SHA256 sha256 = SHA256.Create())
            {
                expected = sha256.ComputeHash(
                    TLSBinary.Concat(clientHello, serverHello));
            }

            CollectionAssert.AreEqual(expected, transcript.ComputeHash());
        }

        [TestMethod]
        public void HkdfExpandLabelEncodesTls13HkdfLabel()
        {
            byte[] encoded = TLS13Hkdf.EncodeHkdfLabel(
                "finished",
                new byte[] { 0xAA, 0xBB },
                32);

            byte[] expected = TLSBinary.Concat(
                new byte[] { 0x00, 0x20 },
                new byte[] { 0x0E },
                Encoding.ASCII.GetBytes("tls13 finished"),
                new byte[] { 0x02, 0xAA, 0xBB });

            CollectionAssert.AreEqual(expected, encoded);
        }

        [TestMethod]
        public void DeriveSecretUsesTranscriptHash()
        {
            byte[] secret = Encoding.ASCII.GetBytes("deterministic secret");
            byte[] messages = TLSHandshakeEncoding.BuildHandshakeMessage(
                TLS13Constants.HandshakeTypeServerHello,
                new byte[] { 0x10, 0x20 });
            byte[] transcriptHash = TLS13Crypto.Hash(
                messages,
                TLS13HashAlgorithm.Sha256);

            byte[] direct = TLS13Hkdf.DeriveSecret(
                secret,
                "c hs traffic",
                transcriptHash,
                TLS13HashAlgorithm.Sha256);
            byte[] fromMessages = TLS13Hkdf.DeriveSecretFromMessages(
                secret,
                "c hs traffic",
                messages,
                TLS13HashAlgorithm.Sha256);

            CollectionAssert.AreEqual(direct, fromMessages);
        }

        [TestMethod]
        public void FinishedVerifyDataIsHmacOfFinishedKeyAndTranscriptHash()
        {
            byte[] baseKey = Encoding.ASCII.GetBytes("handshake traffic secret");
            byte[] transcriptHash = TLS13Crypto.Hash(
                Encoding.ASCII.GetBytes("serialized handshake messages"),
                TLS13HashAlgorithm.Sha256);

            byte[] finishedKey = TLS13Hkdf.ComputeFinishedKey(
                baseKey,
                TLS13HashAlgorithm.Sha256);
            byte[] expectedVerifyData = TLS13Crypto.Hmac(
                finishedKey,
                transcriptHash,
                TLS13HashAlgorithm.Sha256);

            byte[] verifyData = TLS13Hkdf.ComputeFinishedVerifyData(
                baseKey,
                transcriptHash,
                TLS13HashAlgorithm.Sha256);

            CollectionAssert.AreEqual(expectedVerifyData, verifyData);
        }
    }
}
