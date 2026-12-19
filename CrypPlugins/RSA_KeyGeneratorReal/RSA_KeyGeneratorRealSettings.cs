using System.ComponentModel;
using CrypTool.PluginBase;

namespace CrypTool.Plugins.RSAKeyGeneratorReal
{
    public class RSAKeyGeneratorRealSettings : ISettings
    {
        // 使用 string 保證 TaskPane ComboBox 的選項可以被正確綁定
        private string keySize = "2048";

        [TaskPane("Key Size", "RSA key size in bits", null, 0, false, ControlType.ComboBox,
            new string[] { "1024", "2048", "3072", "4096" })]
        public string KeySize
        {
            get => keySize;
            set
            {
                if (keySize == value) return;
                keySize = value;
                PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(KeySize)));
            }
        }

        // 取出安全的 int 值
        public int GetKeySizeBits()
        {
            if (int.TryParse(keySize, out int bits))
            {
                // 下限保護（不要讓 bits < 512）
                if (bits < 512) return 2048;
                return bits;
            }
            return 2048;
        }
        public void Initialize()
        {

        }
        public event PropertyChangedEventHandler PropertyChanged;
    }
}
