using CrypTool.Plugins.TLS13ClientHello;
using CrypTool.Plugins.TLS13ServerHello;
using CrypTool.Plugins.TLS13SessionExport;
using CrypTool.Plugins.TLS13SessionImport;
using CrypTool.Plugins.TLSShared;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using System;
using System.IO;
using System.Text;

namespace UnitTests
{
    [TestClass]
    public class TLS13SessionStateTest
    {
        [TestMethod]
        public void Aes128CodecRoundTripPreservesAllMaterial()
        {
            AssertCodecRoundTrip(0x1301, 16);
        }

        [TestMethod]
        public void Aes256CodecRoundTripPreservesAllMaterial()
        {
            AssertCodecRoundTrip(0x1302, 32);
        }

        [TestMethod]
        public void SerializationUsesUppercaseHexAndExactEnvelope()
        {
            TLS13SessionState state = CreateState(0x1301, 16);
            string text = TLS13SessionStateCodec.Serialize(state);

            StringAssert.StartsWith(text, TLS13SessionStateCodec.BeginMarker);
            StringAssert.Contains(text, "Client-Application-Key: " +
                TLS13SessionStateCodec.ToUpperHex(state.ClientApplicationKey));
            StringAssert.Contains(text, "Cipher-Suite: 0x1301");
            StringAssert.EndsWith(text, TLS13SessionStateCodec.EndMarker +
                Environment.NewLine);
            Assert.IsFalse(text.Contains("0a0b0c"));
        }

        [TestMethod]
        public void MissingDuplicateAndUnknownFieldsAreRejected()
        {
            string valid = ValidText(0x1301, 16);
            AssertRejected(RemoveLine(valid, "Server-Application-IV:"));
            AssertRejected(InsertBeforeEnd(valid,
                "Client-Application-IV: 000102030405060708090A0B"));
            AssertRejected(InsertBeforeEnd(valid, "Unknown-Field: value"));
        }

        [TestMethod]
        public void MalformedHexIsRejected()
        {
            string text = ReplaceField(
                ValidText(0x1301, 16),
                "Client-Application-Key:",
                "GG");
            AssertRejected(text);
        }

        [TestMethod]
        public void WrongAes128AndAes256KeyLengthsAreRejected()
        {
            AssertRejected(ReplaceField(
                ValidText(0x1301, 16),
                "Client-Application-Key:",
                new string('A', 30)));
            AssertRejected(ReplaceField(
                ValidText(0x1302, 32),
                "Server-Application-Key:",
                new string('B', 62)));
        }

        [TestMethod]
        public void WrongIvLengthIsRejected()
        {
            AssertRejected(ReplaceField(
                ValidText(0x1301, 16),
                "Server-Application-IV:",
                new string('C', 22)));
        }

        [TestMethod]
        public void UnsupportedTlsVersionAndCipherSuiteAreRejected()
        {
            AssertRejected(ReplaceField(
                ValidText(0x1301, 16), "TLS-Version:", "0x0303"));
            AssertRejected(ReplaceField(
                ValidText(0x1301, 16), "Cipher-Suite:", "0x1303"));
        }

        [TestMethod]
        public void MalformedEnvelopeAndTrailingContentAreRejected()
        {
            string valid = ValidText(0x1301, 16);
            AssertRejected(valid.Replace(
                TLS13SessionStateCodec.BeginMarker,
                "-----BEGIN OTHER-----"));
            AssertRejected(valid + "TRAILING" + Environment.NewLine);
        }

        [TestMethod]
        public void ExportImportPluginRoundTripWorksForBothSuites()
        {
            AssertPluginRoundTrip(
                TLS13CipherSuite.TlsAes128GcmSha256, 16);
            AssertPluginRoundTrip(
                TLS13CipherSuite.TlsAes256GcmSha384, 32);
        }

        [TestMethod]
        public void ExportMissingInputsRemainSilentlyNotReady()
        {
            TLS13SessionExport plugin = new TLS13SessionExport();
            plugin.ClientApplicationKey = SequentialBytes(16, 1);
            plugin.Execute();

            Assert.IsTrue(string.IsNullOrEmpty(plugin.ExportedFilePath));
            Assert.IsTrue(string.IsNullOrEmpty(plugin.ExportStatus));
            Assert.IsTrue(string.IsNullOrEmpty(plugin.SessionSummary));
        }

        [TestMethod]
        public void MalformedCompleteExportInputIsGenuineFailure()
        {
            string directory = CreateTemporaryDirectory();
            try
            {
                TLS13SessionExport plugin = CreateExporter(
                    directory,
                    TLS13CipherSuite.TlsAes128GcmSha256,
                    15);
                plugin.Execute();

                Assert.IsTrue(string.IsNullOrEmpty(plugin.ExportedFilePath));
                StringAssert.Contains(plugin.ExportStatus, "failed");
                Assert.AreEqual(0, Directory.GetFiles(directory).Length);
            }
            finally
            {
                DeleteDirectory(directory);
            }
        }

        [TestMethod]
        public void OverwriteDisabledRejectsExistingFile()
        {
            string directory = CreateTemporaryDirectory();
            try
            {
                TLS13SessionExport first = CreateExporter(
                    directory,
                    TLS13CipherSuite.TlsAes128GcmSha256,
                    16);
                first.Execute();
                TLS13SessionExport second = CreateExporter(
                    directory,
                    TLS13CipherSuite.TlsAes128GcmSha256,
                    16);
                second.Execute();

                Assert.IsTrue(string.IsNullOrEmpty(second.ExportedFilePath));
                StringAssert.Contains(second.ExportStatus, "already exists");
            }
            finally
            {
                DeleteDirectory(directory);
            }
        }

        [TestMethod]
        public void DuplicateExecutionDoesNotRewriteSuccessfulFile()
        {
            string directory = CreateTemporaryDirectory();
            try
            {
                TLS13SessionExport plugin = CreateExporter(
                    directory,
                    TLS13CipherSuite.TlsAes128GcmSha256,
                    16);
                plugin.Execute();
                DateTime marker = new DateTime(
                    2001, 2, 3, 4, 5, 6, DateTimeKind.Utc);
                File.SetLastWriteTimeUtc(plugin.ExportedFilePath, marker);

                plugin.Execute();

                Assert.AreEqual(
                    marker,
                    File.GetLastWriteTimeUtc(plugin.ExportedFilePath));
            }
            finally
            {
                DeleteDirectory(directory);
            }
        }

        [TestMethod]
        public void ImportFailureClearsStaleSensitiveOutputs()
        {
            string directory = CreateTemporaryDirectory();
            try
            {
                string path = Path.Combine(directory, "state.cxtls13");
                File.WriteAllText(path, ValidText(0x1301, 16),
                    new UTF8Encoding(false));
                TLS13SessionImport plugin = new TLS13SessionImport();
                ((TLS13SessionImportSettings)plugin.Settings).ImportPath = path;
                plugin.Execute();
                Assert.AreEqual(16, plugin.ClientApplicationKey.Length);

                File.WriteAllText(path, "invalid", new UTF8Encoding(false));
                plugin.Execute();

                Assert.AreEqual(0, plugin.NegotiatedCipherSuiteCode);
                Assert.AreEqual(0, plugin.ClientApplicationKey.Length);
                Assert.AreEqual(0, plugin.ClientApplicationIV.Length);
                Assert.AreEqual(0, plugin.ServerApplicationKey.Length);
                Assert.AreEqual(0, plugin.ServerApplicationIV.Length);
                StringAssert.Contains(plugin.ImportStatus, "failed");
            }
            finally
            {
                DeleteDirectory(directory);
            }
        }

        [TestMethod]
        public void SummariesAndStatusesDoNotRevealKeyOrIvValues()
        {
            string directory = CreateTemporaryDirectory();
            try
            {
                TLS13SessionExport exporter = CreateExporter(
                    directory,
                    TLS13CipherSuite.TlsAes128GcmSha256,
                    16);
                string clientKeyHex = TLS13SessionStateCodec.ToUpperHex(
                    exporter.ClientApplicationKey);
                string clientIvHex = TLS13SessionStateCodec.ToUpperHex(
                    exporter.ClientApplicationIV);
                exporter.Execute();

                AssertNotContained(exporter.ExportStatus, clientKeyHex);
                AssertNotContained(exporter.SessionSummary, clientKeyHex);
                AssertNotContained(exporter.ExportStatus, clientIvHex);
                AssertNotContained(exporter.SessionSummary, clientIvHex);

                TLS13SessionImport importer = new TLS13SessionImport();
                ((TLS13SessionImportSettings)importer.Settings).ImportPath =
                    exporter.ExportedFilePath;
                importer.Execute();
                AssertNotContained(importer.ImportStatus, clientKeyHex);
                AssertNotContained(importer.SessionSummary, clientKeyHex);
                AssertNotContained(importer.ImportStatus, clientIvHex);
                AssertNotContained(importer.SessionSummary, clientIvHex);
            }
            finally
            {
                DeleteDirectory(directory);
            }
        }

        private static void AssertCodecRoundTrip(int suiteCode, int keyLength)
        {
            TLS13SessionState original = CreateState(suiteCode, keyLength);
            TLS13SessionState parsed = TLS13SessionStateCodec.Parse(
                TLS13SessionStateCodec.Serialize(original));

            Assert.AreEqual(suiteCode, parsed.NegotiatedCipherSuiteCode);
            CollectionAssert.AreEqual(
                original.ClientApplicationKey, parsed.ClientApplicationKey);
            CollectionAssert.AreEqual(
                original.ClientApplicationIV, parsed.ClientApplicationIV);
            CollectionAssert.AreEqual(
                original.ServerApplicationKey, parsed.ServerApplicationKey);
            CollectionAssert.AreEqual(
                original.ServerApplicationIV, parsed.ServerApplicationIV);
        }

        private static void AssertPluginRoundTrip(
            TLS13CipherSuite suite,
            int keyLength)
        {
            string directory = CreateTemporaryDirectory();
            try
            {
                TLS13SessionExport exporter = CreateExporter(
                    directory, suite, keyLength);
                exporter.Execute();
                Assert.IsTrue(File.Exists(exporter.ExportedFilePath));

                TLS13SessionImport importer = new TLS13SessionImport();
                ((TLS13SessionImportSettings)importer.Settings).ImportPath =
                    exporter.ExportedFilePath;
                importer.Execute();

                Assert.AreEqual(
                    TLS13CipherSuiteInfo.GetParameters(suite).CodePoint,
                    importer.NegotiatedCipherSuiteCode);
                CollectionAssert.AreEqual(
                    exporter.ClientApplicationKey,
                    importer.ClientApplicationKey);
                CollectionAssert.AreEqual(
                    exporter.ClientApplicationIV,
                    importer.ClientApplicationIV);
                CollectionAssert.AreEqual(
                    exporter.ServerApplicationKey,
                    importer.ServerApplicationKey);
                CollectionAssert.AreEqual(
                    exporter.ServerApplicationIV,
                    importer.ServerApplicationIV);
            }
            finally
            {
                DeleteDirectory(directory);
            }
        }

        private static TLS13SessionExport CreateExporter(
            string directory,
            TLS13CipherSuite suite,
            int clientKeyLength)
        {
            TLS13SessionExport plugin = new TLS13SessionExport();
            TLS13SessionExportSettings settings =
                (TLS13SessionExportSettings)plugin.Settings;
            settings.OutputDirectory = directory;
            settings.FileName = "test-session";
            settings.OverwriteExistingFile = false;
            settings.CreateDirectoryIfMissing = true;
            int requiredLength = suite == TLS13CipherSuite.TlsAes128GcmSha256
                ? 16 : 32;
            plugin.ClientApplicationKey = SequentialBytes(clientKeyLength, 1);
            plugin.ClientApplicationIV = SequentialBytes(12, 41);
            plugin.ServerApplicationKey = SequentialBytes(requiredLength, 81);
            plugin.ServerApplicationIV = SequentialBytes(12, 121);
            plugin.HandshakeTranscriptThroughServerFinished =
                BuildNegotiationTranscript(suite);
            return plugin;
        }

        private static byte[] BuildNegotiationTranscript(
            TLS13CipherSuite suite)
        {
            TLS13ClientHelloBuildResult client =
                TLS13ClientHelloBuilder.Build(
                    "",
                    TLS13NamedGroup.Secp256r1,
                    suite);
            TLS13ServerHelloBuildResult server =
                TLS13ServerHelloBuilder.Build(
                    client.ClientHelloBytes,
                    TLS13NamedGroup.Secp256r1,
                    suite);
            return TLSBinary.Concat(
                client.ClientHelloBytes,
                server.ServerHelloBytes);
        }

        private static TLS13SessionState CreateState(int code, int keyLength)
        {
            return TLS13SessionStateCodec.Create(
                code,
                SequentialBytes(keyLength, 10),
                SequentialBytes(12, 50),
                SequentialBytes(keyLength, 90),
                SequentialBytes(12, 130));
        }

        private static string ValidText(int code, int keyLength)
        {
            return TLS13SessionStateCodec.Serialize(CreateState(code, keyLength));
        }

        private static void AssertRejected(string text)
        {
            try
            {
                TLS13SessionStateCodec.Parse(text);
                Assert.Fail("Expected strict session-state parsing to fail.");
            }
            catch (ArgumentException)
            {
            }
        }

        private static string RemoveLine(string text, string prefix)
        {
            StringBuilder result = new StringBuilder();
            foreach (string line in text.Split(new[] { Environment.NewLine },
                StringSplitOptions.RemoveEmptyEntries))
            {
                if (!line.StartsWith(prefix, StringComparison.Ordinal))
                {
                    result.AppendLine(line);
                }
            }
            return result.ToString();
        }

        private static string InsertBeforeEnd(string text, string line)
        {
            return text.Replace(
                TLS13SessionStateCodec.EndMarker,
                line + Environment.NewLine + TLS13SessionStateCodec.EndMarker);
        }

        private static string ReplaceField(
            string text,
            string prefix,
            string value)
        {
            string[] lines = text.Split(new[] { Environment.NewLine },
                StringSplitOptions.RemoveEmptyEntries);
            for (int index = 0; index < lines.Length; index++)
            {
                if (lines[index].StartsWith(prefix, StringComparison.Ordinal))
                {
                    lines[index] = prefix + " " + value;
                }
            }
            return string.Join(Environment.NewLine, lines) +
                Environment.NewLine;
        }

        private static byte[] SequentialBytes(int length, int start)
        {
            byte[] result = new byte[length];
            for (int index = 0; index < result.Length; index++)
            {
                result[index] = (byte)(start + index);
            }
            return result;
        }

        private static string CreateTemporaryDirectory()
        {
            string path = Path.Combine(
                Path.GetTempPath(),
                "CrypXury-TLS13-Session-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(path);
            return path;
        }

        private static void DeleteDirectory(string path)
        {
            if (Directory.Exists(path))
            {
                Directory.Delete(path, true);
            }
        }

        private static void AssertNotContained(string text, string sensitive)
        {
            Assert.IsFalse((text ?? "").Contains(sensitive));
        }
    }
}
