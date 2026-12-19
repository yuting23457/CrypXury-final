using System;
using System.ComponentModel;
using System.Text;
using System.Windows.Controls;
using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.OpenSsl;
using System.IO;

namespace CrypTool.Plugins.RSA_KeyGeneratorFixed
{
    [Author("Your Name", "you@example.com", "Your Org", "https://example.com")]
    [PluginInfo("RSA Key Generator (Fixed)",
        "Generates a fixed or random RSA key pair (for PKCS#1 v1.5 vs v2.2 demonstration)",
        "RSA_KeyGeneratorFixed/userdoc.xml",
        new[] { "RSA_KeyGenerator_fixed/Images/icon.png" })]
    [ComponentCategory(ComponentCategory.CiphersModernAsymmetric)]
    public class RSA_KeyGeneratorFixed : ICrypComponent
    {
        private readonly RSAKeyGeneratorFixedSettings settings = new RSAKeyGeneratorFixedSettings();

        #region Properties

        [PropertyInfo(Direction.OutputData, "Public Key (PEM)", "RSA Public Key", true)]
        public string PublicKey { get; set; }

        [PropertyInfo(Direction.OutputData, "Private Key (PEM)", "RSA Private Key", true)]
        public string PrivateKey { get; set; }

        #endregion

        #region Standard CrypTool Plugin Stuff

        public ISettings Settings => settings;
        public UserControl Presentation => null;
        public void Initialize() { }
        public void Dispose() { }
        public void PreExecution() { }
        public void PostExecution() { }
        public void Stop() { }

        public event StatusChangedEventHandler OnPluginStatusChanged;
        public event GuiLogNotificationEventHandler OnGuiLogNotificationOccured;
        public event PluginProgressChangedEventHandler OnPluginProgressChanged;
        public event PropertyChangedEventHandler PropertyChanged;

        private void OnPropertyChanged(string name)
        {
            EventsHelper.PropertyChanged(PropertyChanged, this, new PropertyChangedEventArgs(name));
        }

        private void GuiLogMessage(string message, NotificationLevel logLevel)
        {
            EventsHelper.GuiLogMessage(OnGuiLogNotificationOccured, this, new GuiLogEventArgs(message, this, logLevel));
        }

        private void ProgressChanged(double value, double max)
        {
            EventsHelper.ProgressChanged(OnPluginProgressChanged, this, new PluginProgressEventArgs(value, max));
        }

        #endregion

        public void Execute()
        {
            ProgressChanged(0, 1);
            try
            {
                if (settings.UseFixedKey)
                {
                    // ✅ 教學用固定金鑰
                    PrivateKey = DemoPrivateKey;
                    PublicKey = DemoPublicKey;
                    GuiLogMessage("Loaded fixed 2048-bit RSA key pair (demo mode).", NotificationLevel.Info);
                }
                else
                {
                    // ✅ 產生隨機金鑰
                    int keySize = settings.KeySize;
                    var random = new SecureRandom();
                    var keyGenParams = new KeyGenerationParameters(random, keySize);
                    var keyGen = new RsaKeyPairGenerator();
                    keyGen.Init(keyGenParams);
                    AsymmetricCipherKeyPair keyPair = keyGen.GenerateKeyPair();

                    // 輸出 PEM 格式
                    PrivateKey = ToPem(keyPair.Private);
                    PublicKey = ToPem(keyPair.Public);

                    GuiLogMessage($"Generated new random RSA key pair ({keySize}-bit).", NotificationLevel.Info);
                }

                OnPropertyChanged(nameof(PrivateKey));
                OnPropertyChanged(nameof(PublicKey));
            }
            catch (Exception ex)
            {
                GuiLogMessage($"Key generation failed: {ex.Message}", NotificationLevel.Error);
            }
            ProgressChanged(1, 1);
        }

        private string ToPem(object key)
        {
            using (StringWriter sw = new StringWriter())
            {
                PemWriter pw = new PemWriter(sw);
                pw.WriteObject(key);
                pw.Writer.Flush();
                return sw.ToString();
            }
        }

        // 🧱 固定示範金鑰 (2048-bit)
        private const string DemoPrivateKey = @"MIIEpAIBAAKCAQEAxAxQqPw3YXomD9cLZlTkeZkKkr2rP7HnmBW+oimxYQpEXWrH 
qHnSmxPi9ePFl9kE0U12N1uO+txFqJYbwa/fJjskjFXePt77ciwh9bD1p4rKkEjG
oCCOeDqCk0b6QkVY90Wv4zMbZuhgPk3D+bftmOnb+cvZKQ+okTPWmAOKfQvCpbHw
cV6LKWW6VMMpXvnXKygY0p5oZJNEybjMucKzShYV7+4OZoLJvZpi5OJCVz+Vj8ZC
lsj+yT8v6f8ILH4znH1hFhRJqVItjoqFtr6b6Zp5S4DY17zOSu/NxO1OclFEP6Tg
2pTFjIoFc3fn/sKhMZ3lNsCUb8Ej4w/ZMRyHvwIDAQABAoIBABaYi/jlwI/Ac6Dh
/0lZgZMXTqSkYvwE7ebrd8clJxILs2Lk2IFRVldpOcyKw3Rm2lpkP6g1PuEVv0XZ
x6DPzUwT43qp+X/fjA21g5pI7NQdQqLkGbKmp3l3WqjX8Ax8Z4A3T9MNUwZc4Dfl
7yIReiUcuUpLUQUQ+5zF0gi4EgcZP2U2M6Zyzn3rdEjzqFi/7KakRnS/ZMcp8htd
k07EDEuf5paPYtgg8Z5qbiYMRuZp8cKuDZl6x7hV6O9RymPB8pRdjW16KndP2bY8
RG3Gn8lKTVsxTwWl3Y7K2oVmgFHPoCxxyQUKePf2ef1OQns9h7k3O5MPTzq+E/KP
7o5NRuECgYEA9PLypDDcgzjFZpTkK/UypuWbaWzvE5uxt2KrJHRo3WwKxF4NaSKW
s6eEkW8ikAqC4gJxS6c5/qQrcdrPZzDZbMhl5nNOmSPXkOMYQOcKiZKYB7qL5sAf
w1mMQHVaOmgFiKPXU2BkT0n+mx4kAtUAmDo8L50O4XhAOTPr3A0J1osCgYEAzw+V
oAo5Cj6+/S1pqC8XxXPIBWxBrfA+ylkp5qvYuv9bHOSkCEq7zOhFscHzZgOnMIVP
8wPY5AbvmtnKpPFjSFKMMWnxAyv1cb2GRC9gSeFFxx2BWwSuKR3MJyUouMZqIzZa
5xFQFTpE0V1BqJ3HkQDTt0YqDYi2b30Yd4LTLhsCgYEAkLoSnR+xdRMpAr0jGqDs
a3yMdsfAPQJkFJ3a0fCFQ1h1QAvl9Ds91xApzXbO9cdwbzUJRpwMnH75XxyrPGt7
YgPtAg7PB3GSRRlyiQ8d+vBg62L6RRsNBgBDqFbPlpO6M0MZJvj1QEy+32ZpiGQi
nVgApZUVkCyy2QUWM6J7ljUCgYEAs+v4zY6Z3UgWr2i4F5T3Ur4mxN3H9g8zYdH5
5EBCrOdTSUXkRyKq5M9uC3pTqZ+gL2oNcl3ThHnyQ8XvLMqQ2vVW+tDZLPSPQJgS
YX22uj8cqXbxM8RJk0jCQGeO5gr/bvD0/EGcp0EITfP4eGkKE2hFTS13dAyVD8JS
5lzQxXkCgYAMbFlTzRQCVY+KIVNoL6Jsy3mbMtV2QwbgMoyHD5BRbNOMRLXQLU4C
MNtQoyHbDDoeAUrh5iS+9K61C3oHxV8mViR/yEbaWRe8VQWpmBq7AyN5FqCkcQZz
V+Vko8UZzKgxYiqoHT4zO/xQFc7RqMdKOKvfdMABkWFD+qylWj5zKw==
";

        private const string DemoPublicKey = @"MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAxAxQqPw3YXomD9cLZlTk
eZkKkr2rP7HnmBW+oimxYQpEXWrHqHnSmxPi9ePFl9kE0U12N1uO+txFqJYbwa/f
JjskjFXePt77ciwh9bD1p4rKkEjGoCCOeDqCk0b6QkVY90Wv4zMbZuhgPk3D+bft
mOnb+cvZKQ+okTPWmAOKfQvCpbHwcV6LKWW6VMMpXvnXKygY0p5oZJNEybjMucKz
ShYV7+4OZoLJvZpi5OJCVz+Vj8ZCls j+yT8v6f8ILH4znH1hFhRJqVItjoqFtr6b6Zp5S4DY17zOSu/NxO1OclFEP6Tg2pTFjIoFc3fn/sKhMZ3lNsCUb8Ej4w/ZMRyHvwIDAQAB
";
    }
}
