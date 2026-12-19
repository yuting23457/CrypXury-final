using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using System.ComponentModel;

namespace CrypTool.Plugins.PKIOCSP
{
    public class PKIOCSPSettings : ISettings
    {
        private string responder = "OCSP Responder";

        [TaskPane("Responder", "OCSP responder name", null, 0, false, ControlType.TextBox)]
        public string Responder
        {
            get => responder;
            set { responder = value; OnPropertyChanged("Responder"); }
        }

        public event PropertyChangedEventHandler PropertyChanged;
        private void OnPropertyChanged(string name) => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
        public void Initialize() { }
    }
}
