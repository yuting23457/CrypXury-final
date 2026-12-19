using CrypTool.PluginBase;
using System.ComponentModel;

namespace CrypTool.Plugins.DiffieHellmanKeyExchange
{
    public class DiffieHellmanKeyExchangeSettings : ISettings
    {
        private int _prime;
        private int _generator;
        private int _aliceSecret;
        private int _bobSecret;

        public DiffieHellmanKeyExchangeSettings()
        {
            // Set default values
            _prime = 353;
            _generator = 3;
            _aliceSecret = 97; 
            _bobSecret = 233;
        }

        [PropertyInfo(Direction.InputData, "Prime (p)", "The prime number used in the key exchange.")]
        public int Prime
        {
            get { return _prime; }
            set { _prime = value; OnPropertyChanged(nameof(Prime)); }
        }

        [PropertyInfo(Direction.InputData, "Generator (g)", "The generator used in the key exchange.")]
        public int Generator
        {
            get { return _generator; }
            set { _generator = value; OnPropertyChanged(nameof(Generator)); }
        }

        [PropertyInfo(Direction.InputData, "Alice's Secret (q)", "Alice's private key.")]
        public int AliceSecret
        {
            get { return _aliceSecret; }
            set { _aliceSecret = value; OnPropertyChanged(nameof(AliceSecret)); }
        }

        [PropertyInfo(Direction.InputData, "Bob's Secret (r)", "Bob's private key.")]
        public int BobSecret
        {
            get { return _bobSecret; }
            set { _bobSecret = value; OnPropertyChanged(nameof(BobSecret)); }
        }

        public void Initialize() {}

        public event PropertyChangedEventHandler PropertyChanged;

        protected void OnPropertyChanged(string name)
        {
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
        }
    }
}
