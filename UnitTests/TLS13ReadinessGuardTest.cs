using CrypTool.Plugins.TLS13ApplicationKeySchedule;
using CrypTool.Plugins.TLS13ClientFinished;
using CrypTool.Plugins.TLS13ClientHello;
using CrypTool.Plugins.TLS13KeySchedule;
using CrypTool.Plugins.TLS13ServerAuthentication;
using CrypTool.Plugins.TLS13ServerFinished;
using CrypTool.Plugins.TLS13ServerHello;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace UnitTests
{
    [TestClass]
    public class TLS13ReadinessGuardTest
    {
        [TestMethod]
        public void MultiInputPluginsReturnSilentlyUntilRequiredInputsArrive()
        {
            TLS13ServerHello serverHello = new TLS13ServerHello();
            serverHello.Execute();
            Assert.IsNull(serverHello.ServerHelloBytes);
            Assert.IsNull(serverHello.ServerHelloSummary);

            TLS13KeySchedule keySchedule = new TLS13KeySchedule();
            keySchedule.ClientKeySharePublic = new byte[] { 0x04 };
            keySchedule.Execute();
            Assert.IsNull(keySchedule.ECDHESharedSecret);
            Assert.IsNull(keySchedule.KeyScheduleSummary);

            TLS13ServerAuthentication serverAuthentication =
                new TLS13ServerAuthentication();
            serverAuthentication.ClientHelloBytes = new byte[] { 0x01 };
            serverAuthentication.ServerHelloBytes = new byte[] { 0x02 };
            serverAuthentication.Execute();
            Assert.IsNull(serverAuthentication.ServerAuthenticationBytes);
            Assert.IsNull(serverAuthentication.ServerAuthenticationSummary);

            TLS13ServerFinished serverFinished = new TLS13ServerFinished();
            serverFinished.ServerHandshakeTrafficSecret = new byte[32];
            serverFinished.ClientHelloBytes = new byte[] { 0x01 };
            serverFinished.Execute();
            Assert.IsNull(serverFinished.ServerFinishedBytes);
            Assert.IsNull(serverFinished.ServerFinishedSummary);

            TLS13ApplicationKeySchedule applicationKeySchedule =
                new TLS13ApplicationKeySchedule();
            applicationKeySchedule.HandshakeSecret = new byte[32];
            applicationKeySchedule.Execute();
            Assert.IsNull(applicationKeySchedule.MasterSecret);
            Assert.IsNull(
                applicationKeySchedule.ApplicationKeyScheduleSummary);

            TLS13ClientFinished clientFinished = new TLS13ClientFinished();
            clientFinished.ClientHandshakeTrafficSecret = new byte[32];
            clientFinished.Execute();
            Assert.IsNull(clientFinished.ClientFinishedBytes);
            Assert.IsNull(clientFinished.ClientFinishedSummary);
        }

        [TestMethod]
        public void ReadinessGuardDoesNotOverwritePreviousSuccessfulOutputs()
        {
            TLS13ClientHelloBuildResult client =
                TLS13ClientHelloBuilder.Build("");

            TLS13ServerHello serverHello = new TLS13ServerHello();
            serverHello.ClientHelloBytes = client.ClientHelloBytes;
            serverHello.Execute();

            byte[] firstServerHello = serverHello.ServerHelloBytes;
            Assert.IsNotNull(firstServerHello);
            Assert.IsTrue(firstServerHello.Length > 0);

            serverHello.ClientHelloBytes = new byte[0];
            serverHello.Execute();

            CollectionAssert.AreEqual(
                firstServerHello,
                serverHello.ServerHelloBytes);
            Assert.IsFalse(
                string.IsNullOrWhiteSpace(serverHello.ServerHelloSummary));
        }
    }
}
