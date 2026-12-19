using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using Newtonsoft.Json.Linq;
using System;
using System.ComponentModel;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Windows.Controls;

namespace CrypTool.Plugins.AI_try
{
    [Author("ACS", "edu", "ntcu", "")]
    [PluginInfo(
        "AI_try",
        "Simulated AI teaching assistant component.",
        "AI_try/userdoc.xml",
        new[] { "CrypWin/images/default.png" }
    )]
    [ComponentCategory(ComponentCategory.ToolsMisc)]
    public class AI_try : ICrypComponent
    {
        private readonly AI_trySettings _settings =
            new AI_trySettings();

        
        private string _algorithm;
        private string _apiKey;
        private string _result;
        private string _question;
        private string _explanation;
        private string _inputData;
        private string _parameters;
        private string _outputData;

        #region Inputs

        [PropertyInfo(Direction.InputData,
            "Algorithm",
            "Algorithm name",
            true)]
        public string Algorithm
        {
            get => _algorithm;
            set
            {
                _algorithm = value;
                OnPropertyChanged(nameof(Algorithm));
            }
        }


        [PropertyInfo(Direction.InputData,
            "API Key",
            "OpenAI API key. Leave empty to disable AI explanation.",
            false)]
        public string ApiKey
        {
            get => _apiKey;
            set
            {
                _apiKey = value;
                OnPropertyChanged(nameof(ApiKey));
            }
        }


        [PropertyInfo(Direction.InputData,
            "Result",
            "Verification or execution result",
            false)]
        public string Result
        {
            get => _result;
            set
            {
                _result = value;
                OnPropertyChanged(nameof(Result));
            }
        }

        [PropertyInfo(Direction.InputData,
            "Question",
            "Student question",
            false)]
        public string Question
        {
            get => _question;
            set
            {
                _question = value;
                OnPropertyChanged(nameof(Question));
            }
        }

        #endregion

        #region Outputs

        [PropertyInfo(Direction.OutputData,
            "Explanation",
            "AI generated explanation",
            false)]
        public string Explanation
        {
            get => _explanation;
            set
            {
                _explanation = value;
                OnPropertyChanged(nameof(Explanation));
            }
        }

        [PropertyInfo(Direction.InputData, "Input Data", "Input data from the template", false)]
        public string InputData
        {
            get => _inputData;
            set
            {
                _inputData = value;
                OnPropertyChanged(nameof(InputData));
            }
        }


        [PropertyInfo(Direction.InputData, "Parameters", "Parameter settings from the template", false)]
        public string Parameters
        {
            get => _parameters;
            set
            {
                _parameters = value;
                OnPropertyChanged(nameof(Parameters));
            }
        }

        [PropertyInfo(Direction.InputData, "Output Data", "Output data from the template", false)]
        public string OutputData
        {
            get => _outputData;
            set
            {
                _outputData = value;
                OnPropertyChanged(nameof(OutputData));
            }
        }

        #endregion

        public void Execute()
        {
            
            ProgressChanged(0, 1);

            try
            {
                string apiKey = ApiKey;

                string prompt =
                $@"You are an AI teaching assistant integrated into the CryptXplore educational platform.

                Your role is to help students understand cryptographic algorithms by explaining the execution of the current learning template.

                The information provided below comes from a CrypTool template used for educational purposes.
              
                Your goal is to explain what happens in the current execution, help students understand the algorithm, and relate the explanation to the values shown in the template.

                Instructions:
                1. Use ONLY the information explicitly provided in the current template.
                2. Do NOT invent parameters, keys, execution steps,algorithm behaviors,or implementation details that are not explicitly shown.
                3. Do NOT speculate about implementation details or make assumptions beyond the provided information.
                4. Never criticize, evaluate, or comment on the completeness of the template.
                5. Never mention phrases such as:
                   - ""the template does not provide...""
                   - ""the implementation is incomplete...""
                   - ""insufficient information...""
                   - ""it may be...""
                   - ""possibly...""
                   - ""unknown...""
                6. Treat the current template as a complete teaching example and explain it positively.
                7. Explain the execution based on the current template instead of only giving textbook definitions.
                8. Relate your explanation to the actual values shown in the template whenever possible.
                9. Clearly distinguish between:
                   • standard characteristics of the algorithm
                   • adjustable settings provided by the educational template
                10. Do NOT describe template-adjustable settings as real-world security recommendations unless explicitly stated.

                11. Do NOT infer cryptographic applications, security guarantees, implementation details, or performance characteristics that are not directly supported by the template.

                12. Do NOT claim that outputs are:
                   • absolutely unique
                   • collision-free
                   • impossible to reverse
                   • guaranteed secure
                   • suitable for authentication
                unless these statements are explicitly supported by the current template.

                13. When describing output length, distinguish between:
                   • the output length selected in this execution
                   • the general output-length capability of the algorithm.

                14. When describing message length, use the unit shown in the template (characters, bytes, bits, etc.). Do not convert between units unless the template explicitly provides enough information.

                15. If the execution result indicates SUCCESS, explain that the operation completed successfully and produced the shown output.
                Do not extend this into unsupported security claims.

                16. If the execution result is VALID or INVALID, explain the meaning of that result within the current cryptographic workflow without discussing missing implementation details.
                17. Focus on helping students understand the current execution by explaining::
                    • the execution workflow
                    • the purpose of each displayed parameter
                    • the cryptographic concepts directly related to the current template
                    • the meaning of the output
                    • the execution or verification result
                18. If the student's question refers to a specific parameter, result, or execution step, answer that topic first, then provide any additional explanation needed to understand the current template.
                19. Use a positive, educational, beginner-friendly tone suitable for university students learning cryptography.
                20. Answer in Traditional Chinese.

                Current Template:

                Algorithm:
                {Algorithm}

                Input Data:
                {InputData}

                Parameters:
                {Parameters}

                Output Data:
                {OutputData}

                Execution Result:
                {Result}

                Student Question:
                {Question}

                Please organize your answer using the following sections:

                【Current Template Overview】
                Describe the current template execution, including the algorithm, important parameters, input, output, and result.

                【Related Cryptographic Concept】
                Explain the cryptographic concepts directly related to the current template.

                【Answer】
                Answer the student's question based on the current template.

                【Learning Notes】
                Provide additional learning tips,  key observations, or practical understanding related to this template without discussing template limitations.
";

                if (string.IsNullOrWhiteSpace(apiKey))
                {
                    apiKey = Environment.GetEnvironmentVariable("OPENAI_API_KEY");
                }

                if (string.IsNullOrWhiteSpace(apiKey))
                {
                    GuiLogMessage("No API Key provided. AI explanation skipped.", NotificationLevel.Info);
                    Explanation = "未輸入API Key，因此本次不顯示 AI 教學說明。\n" +
                                  "若要啟用 AI 功能，請在 API Key欄位貼上有效的API Key。";
                    
                    ProgressChanged(1, 1);
                    return;
                }


                using (HttpClient client = new HttpClient())
                {
                    client.DefaultRequestHeaders.Add(
                        "Authorization",
                        $"Bearer {apiKey}");

                    string escapedPrompt = prompt
                        .Replace("\\", "\\\\")
                        .Replace("\"", "\\\"")
                        .Replace("\r", "")
                        .Replace("\n", "\\n");

                    string jsonBody =
                    $@"{{
                        ""model"": ""gpt-4.1-mini"",
                        ""input"": ""{escapedPrompt}""
                    }}";

                    HttpContent content =
                        new StringContent(
                            jsonBody,
                            Encoding.UTF8,
                            "application/json");

                    var responseTask =
                        client.PostAsync(
                            "https://api.openai.com/v1/responses",
                            content);

                    responseTask.Wait();

                    var response = responseTask.Result;

                    var readTask =
                        response.Content.ReadAsStringAsync();

                    readTask.Wait();

                    string jsonResult = readTask.Result;

                    JObject parsed = JObject.Parse(jsonResult);

                    Explanation =
                        parsed["output"][0]["content"][0]["text"].ToString();
                }
            }
            catch (Exception ex)
            {
                Explanation = ex.ToString();
            }

            ProgressChanged(1, 1);
        }

        #region Standard Plugin Members

        public ISettings Settings => _settings;

        public UserControl Presentation => null;

        public void PreExecution()
        {
        }

        public void PostExecution()
        {
        }

        public void Stop()
        {
        }

        public void Initialize()
        {
        }

        public void Dispose()
        {
        }

        #endregion

        #region Events

        public event StatusChangedEventHandler OnPluginStatusChanged;

        public event GuiLogNotificationEventHandler
            OnGuiLogNotificationOccured;

        public event PluginProgressChangedEventHandler
            OnPluginProgressChanged;

        public event PropertyChangedEventHandler PropertyChanged;

        private void GuiLogMessage(
            string message,
            NotificationLevel logLevel)
        {
            EventsHelper.GuiLogMessage(
                OnGuiLogNotificationOccured,
                this,
                new GuiLogEventArgs(
                    message,
                    this,
                    logLevel));
        }

        private void OnPropertyChanged(string name)
        {
            EventsHelper.PropertyChanged(
                PropertyChanged,
                this,
                new PropertyChangedEventArgs(name));
        }

        private void ProgressChanged(
            double value,
            double max)
        {
            EventsHelper.ProgressChanged(
                OnPluginProgressChanged,
                this,
                new PluginProgressEventArgs(value, max));
        }

        #endregion
    }
}