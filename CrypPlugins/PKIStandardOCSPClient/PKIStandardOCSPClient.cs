using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using Org.BouncyCastle.Ocsp;
using System;
using System.ComponentModel;
using System.IO;
using System.Net;
using System.Text;
using System.Windows.Controls;

namespace CrypTool.Plugins.PKIStandardOCSPClient
{
    [PluginInfo(
        "PKI Standard OCSP Client",
        "Send a standard OCSP request to a responder and output the raw OCSP response",
        "PKIStandardOCSPClient/userdoc.xml",
        new[] { "CrypWin/images/default.png" })]
    [ComponentCategory(ComponentCategory.Protocols)]
    public class PKIStandardOCSPClient : ICrypComponent
    {
        private readonly PKIStandardOCSPClientSettings settings =
            new PKIStandardOCSPClientSettings();
        private readonly PKIStandardOCSPClientPresentation presentation =
            new PKIStandardOCSPClientPresentation();

        private readonly object requestLock = new object();
        private HttpWebRequest activeRequest;
        private volatile bool stopRequested;

        private string ocspRequestDerBase64;
        private string responderUrl;
        private string ocspResponseDerBase64;
        private string httpStatus;
        private string networkStatus;
        private string responseSize;
        private string detail;

        [PropertyInfo(Direction.InputData, "OCSP Request DER Base64", "Standard DER encoded OCSPRequest as Base64", true)]
        public string OCSPRequestDerBase64
        {
            get { return ocspRequestDerBase64; }
            set { ocspRequestDerBase64 = value; }
        }

        [PropertyInfo(Direction.InputData, "Responder URL", "OCSP responder URL", true)]
        public string ResponderUrl
        {
            get { return responderUrl; }
            set { responderUrl = value; }
        }

        [PropertyInfo(Direction.OutputData, "OCSP Response DER Base64", "Raw DER encoded OCSPResponse as Base64", false)]
        public string OCSPResponseDerBase64
        {
            get { return ocspResponseDerBase64; }
            private set
            {
                ocspResponseDerBase64 = value;
                OnPropertyChanged("OCSPResponseDerBase64");
            }
        }

        [PropertyInfo(Direction.OutputData, "HTTP Status", "HTTP transport status", false)]
        public string HttpStatus
        {
            get { return httpStatus; }
            private set
            {
                httpStatus = value;
                OnPropertyChanged("HttpStatus");
            }
        }

        [PropertyInfo(Direction.OutputData, "Network Status", "Transport status such as SUCCESS, TIMEOUT, HTTP ERROR, or INVALID REQUEST", false)]
        public string NetworkStatus
        {
            get { return networkStatus; }
            private set
            {
                networkStatus = value;
                OnPropertyChanged("NetworkStatus");
            }
        }

        [PropertyInfo(Direction.OutputData, "Response Size", "OCSP response size in bytes", false)]
        public string ResponseSize
        {
            get { return responseSize; }
            private set
            {
                responseSize = value;
                OnPropertyChanged("ResponseSize");
            }
        }

        [PropertyInfo(Direction.OutputData, "Detail", "Detailed OCSP transport information", false)]
        public string Detail
        {
            get { return detail; }
            private set
            {
                detail = value;
                OnPropertyChanged("Detail");
            }
        }

        public void Execute()
        {
            ResetOutputs();
            stopRequested = false;
            UpdatePresentation("NOT STARTED", Safe(ResponderUrl), "POST", "-", "-", "-", "-", "Not Received");

            byte[] requestBytes;
            string requestMessage;
            if (!TryParseOcspRequest(out requestBytes, out requestMessage))
            {
                Finish("INVALID REQUEST", "-", "-", "-", "-", "Not Received", requestMessage);
                return;
            }

            Uri responderUri;
            string urlMessage;
            if (!TryValidateResponderUrl(out responderUri, out urlMessage))
            {
                Finish("INVALID URL", "-", requestBytes.Length + " bytes", "-", "-", "Not Received", urlMessage);
                return;
            }

            try
            {
                SendRequest(responderUri, requestBytes);
            }
            catch (WebException ex)
            {
                if (stopRequested)
                {
                    Finish("CANCELLED", "-", requestBytes.Length + " bytes", "-", "-", "Not Received", "OCSP request was cancelled.");
                    return;
                }

                HandleWebException(ex, requestBytes.Length);
            }
            catch (ResponseTooLargeException)
            {
                Finish("RESPONSE TOO LARGE", "-", requestBytes.Length + " bytes", "-", "-", "Not Received", "OCSP response exceeded configured maximum response size while reading the response stream.");
            }
            catch (IOException ex)
            {
                if (stopRequested)
                {
                    Finish("CANCELLED", "-", requestBytes.Length + " bytes", "-", "-", "Not Received", "OCSP request was cancelled.");
                    return;
                }

                Finish("NETWORK ERROR", "-", requestBytes.Length + " bytes", "-", "-", "Not Received", "I/O error while sending OCSP request: " + ex.Message);
            }
            catch (Exception ex)
            {
                if (stopRequested)
                {
                    Finish("CANCELLED", "-", requestBytes.Length + " bytes", "-", "-", "Not Received", "OCSP request was cancelled.");
                    return;
                }

                Finish("NETWORK ERROR", "-", requestBytes.Length + " bytes", "-", "-", "Not Received", "Network error while sending OCSP request: " + ex.Message);
            }
            finally
            {
                lock (requestLock)
                {
                    activeRequest = null;
                }
            }
        }

        private bool TryParseOcspRequest(
            out byte[] requestBytes,
            out string message)
        {
            requestBytes = new byte[0];
            message = "";

            if (string.IsNullOrWhiteSpace(OCSPRequestDerBase64))
            {
                message = "No OCSPRequest DER Base64 input.";
                return false;
            }

            try
            {
                requestBytes = Convert.FromBase64String(OCSPRequestDerBase64.Trim());
            }
            catch (FormatException ex)
            {
                message = "OCSP request input is not valid Base64: " + ex.Message;
                return false;
            }

            try
            {
                OcspReq request = new OcspReq(requestBytes);
                Req[] requests = request.GetRequestList();
                if (requests == null || requests.Length == 0)
                {
                    message = "OCSPRequest contains no certificate requests.";
                    return false;
                }

                message = "OCSPRequest parsed. Request count: " + requests.Length;
                return true;
            }
            catch (Exception ex)
            {
                message = "Input is not a valid OCSPRequest structure: " + ex.Message;
                return false;
            }
        }

        private bool TryValidateResponderUrl(
            out Uri uri,
            out string message)
        {
            uri = null;
            message = "";

            if (string.IsNullOrWhiteSpace(ResponderUrl))
            {
                message = "Responder URL is empty.";
                return false;
            }

            if (!Uri.TryCreate(ResponderUrl.Trim(), UriKind.Absolute, out uri))
            {
                message = "Responder URL is not an absolute URI.";
                return false;
            }

            if (!string.Equals(uri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase) &&
                !string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
            {
                message = "Only http and https responder URLs are allowed.";
                return false;
            }

            message = "Responder URL accepted.";
            return true;
        }

        private void SendRequest(Uri responderUri, byte[] requestBytes)
        {
            HttpWebRequest request =
                (HttpWebRequest)WebRequest.Create(responderUri);
            request.Method = "POST";
            request.ContentType = "application/ocsp-request";
            request.Accept = "application/ocsp-response";
            request.Timeout = ClampTimeoutSeconds() * 1000;
            request.ReadWriteTimeout = ClampTimeoutSeconds() * 1000;
            request.AllowAutoRedirect = false;
            request.ContentLength = requestBytes.Length;

            lock (requestLock)
            {
                activeRequest = request;
            }

            using (Stream requestStream = request.GetRequestStream())
            {
                if (stopRequested)
                {
                    throw new WebException("Cancelled by user.", WebExceptionStatus.RequestCanceled);
                }

                requestStream.Write(requestBytes, 0, requestBytes.Length);
            }

            using (HttpWebResponse response =
                (HttpWebResponse)request.GetResponse())
            {
                string httpStatusValue =
                    ((int)response.StatusCode) + " " + response.StatusDescription;

                if ((int)response.StatusCode < 200 ||
                    (int)response.StatusCode >= 300)
                {
                    Finish("HTTP ERROR", httpStatusValue, requestBytes.Length + " bytes", response.ContentType, "-", "Not Received", "Responder returned a non-success HTTP status.");
                    return;
                }

                if (!IsOcspContentType(response.ContentType))
                {
                    Finish("INVALID CONTENT TYPE", httpStatusValue, requestBytes.Length + " bytes", response.ContentType, "-", "Not Received", "Expected application/ocsp-response but received: " + Safe(response.ContentType));
                    return;
                }

                int maximumBytes = ClampMaximumResponseBytes();
                if (response.ContentLength > maximumBytes)
                {
                    Finish("RESPONSE TOO LARGE", httpStatusValue, requestBytes.Length + " bytes", response.ContentType, response.ContentLength + " bytes", "Not Received", "Content-Length exceeds configured maximum response size.");
                    return;
                }

                byte[] responseBytes =
                    ReadResponseBytes(response.GetResponseStream(), maximumBytes);
                if (responseBytes.Length == 0)
                {
                    Finish("EMPTY RESPONSE", httpStatusValue, requestBytes.Length + " bytes", response.ContentType, "0 bytes", "Not Received", "Responder returned an empty body.");
                    return;
                }

                if (!TryParseOcspResponse(responseBytes, out string responseParseMessage))
                {
                    Finish("INVALID RESPONSE", httpStatusValue, requestBytes.Length + " bytes", response.ContentType, responseBytes.Length + " bytes", "Received", responseParseMessage);
                    return;
                }

                OCSPResponseDerBase64 =
                    Convert.ToBase64String(responseBytes);
                Finish("SUCCESS", httpStatusValue, requestBytes.Length + " bytes", response.ContentType, responseBytes.Length + " bytes", "Received", BuildSuccessDetail(responderUri, requestBytes.Length, httpStatusValue, response.ContentType, responseBytes.Length, responseParseMessage));
            }
        }

        private void HandleWebException(
            WebException ex,
            int requestSize)
        {
            if (ex.Status == WebExceptionStatus.Timeout)
            {
                Finish("TIMEOUT", "-", requestSize + " bytes", "-", "-", "Not Received", "OCSP responder request timed out.");
                return;
            }

            if (ex.Status == WebExceptionStatus.RequestCanceled)
            {
                Finish("CANCELLED", "-", requestSize + " bytes", "-", "-", "Not Received", "OCSP request was cancelled.");
                return;
            }

            HttpWebResponse response = ex.Response as HttpWebResponse;
            if (response != null)
            {
                using (response)
                {
                    string httpStatusValue =
                        ((int)response.StatusCode) + " " + response.StatusDescription;
                    Finish("HTTP ERROR", httpStatusValue, requestSize + " bytes", response.ContentType, "-", "Not Received", "Responder returned HTTP error: " + httpStatusValue);
                }
                return;
            }

            Finish("NETWORK ERROR", "-", requestSize + " bytes", "-", "-", "Not Received", "Network error while sending OCSP request: " + ex.Message);
        }

        private byte[] ReadResponseBytes(
            Stream responseStream,
            int maximumBytes)
        {
            if (responseStream == null)
            {
                return new byte[0];
            }

            using (MemoryStream memory = new MemoryStream())
            {
                byte[] buffer = new byte[8192];
                while (true)
                {
                    if (stopRequested)
                    {
                        throw new WebException("Cancelled by user.", WebExceptionStatus.RequestCanceled);
                    }

                    int read = responseStream.Read(buffer, 0, buffer.Length);
                    if (read <= 0)
                    {
                        break;
                    }

                    if (memory.Length + read > maximumBytes)
                    {
                        throw new ResponseTooLargeException();
                    }

                    memory.Write(buffer, 0, read);
                }

                return memory.ToArray();
            }
        }

        private bool TryParseOcspResponse(
            byte[] responseBytes,
            out string message)
        {
            message = "";

            try
            {
                OcspResp response = new OcspResp(responseBytes);
                message = "OCSP Response Status Code: " + response.Status;
                return true;
            }
            catch (Exception ex)
            {
                message = "Received data is not a valid OCSPResponse structure: " + ex.Message;
                return false;
            }
        }

        private bool IsOcspContentType(string contentType)
        {
            if (string.IsNullOrWhiteSpace(contentType))
            {
                return false;
            }

            string mediaType = contentType.Split(';')[0].Trim();
            return string.Equals(mediaType, "application/ocsp-response", StringComparison.OrdinalIgnoreCase);
        }

        private string BuildSuccessDetail(
            Uri responderUri,
            int requestSize,
            string httpStatusValue,
            string contentType,
            int responseBytes,
            string responseParseMessage)
        {
            StringBuilder builder = new StringBuilder();
            builder.AppendLine("STANDARD OCSP CLIENT");
            builder.AppendLine();
            builder.AppendLine("Transport: SUCCESS");
            builder.AppendLine("Method: POST");
            builder.AppendLine("Responder URL: " + responderUri);
            builder.AppendLine("Request Size: " + requestSize + " bytes");
            builder.AppendLine("HTTP Status: " + httpStatusValue);
            builder.AppendLine("Content-Type: " + Safe(contentType));
            builder.AppendLine("Response Size: " + responseBytes + " bytes");
            builder.AppendLine("OCSP Response Structure: Parsed");
            builder.AppendLine(responseParseMessage);
            builder.AppendLine();
            builder.AppendLine("Certificate Revocation Status:");
            builder.AppendLine("NOT VERIFIED");
            builder.AppendLine();
            builder.AppendLine("Next Step:");
            builder.AppendLine("Pass OCSPResponseDerBase64 to PKIStandardOCSPVerify.");
            return builder.ToString().TrimEnd();
        }

        private void Finish(
            string finalNetworkStatus,
            string finalHttpStatus,
            string requestSize,
            string contentType,
            string finalResponseSize,
            string ocspResponseState,
            string finalDetail)
        {
            NetworkStatus = finalNetworkStatus;
            HttpStatus = finalHttpStatus;
            ResponseSize = finalResponseSize;
            if (!"SUCCESS".Equals(finalNetworkStatus, StringComparison.OrdinalIgnoreCase))
            {
                OCSPResponseDerBase64 = "";
            }

            Detail = BuildDetail(finalNetworkStatus, finalHttpStatus, requestSize, contentType, finalResponseSize, finalDetail);
            UpdatePresentation(finalNetworkStatus, Safe(ResponderUrl), "POST", requestSize, finalHttpStatus, contentType, finalResponseSize, ocspResponseState);
        }

        private string BuildDetail(
            string finalNetworkStatus,
            string finalHttpStatus,
            string requestSize,
            string contentType,
            string finalResponseSize,
            string finalDetail)
        {
            if ("SUCCESS".Equals(finalNetworkStatus, StringComparison.OrdinalIgnoreCase))
            {
                return finalDetail;
            }

            StringBuilder builder = new StringBuilder();
            builder.AppendLine("STANDARD OCSP CLIENT");
            builder.AppendLine();
            builder.AppendLine("Transport: " + finalNetworkStatus);
            builder.AppendLine("Method: POST");
            builder.AppendLine("Responder URL: " + Safe(ResponderUrl));
            builder.AppendLine("Request Size: " + Safe(requestSize));
            builder.AppendLine("HTTP Status: " + Safe(finalHttpStatus));
            builder.AppendLine("Content-Type: " + Safe(contentType));
            builder.AppendLine("Response Size: " + Safe(finalResponseSize));
            builder.AppendLine();
            builder.AppendLine(finalDetail);
            builder.AppendLine();
            builder.AppendLine("Certificate Revocation Status:");
            builder.AppendLine("NOT VERIFIED");
            return builder.ToString().TrimEnd();
        }

        private void UpdatePresentation(
            string presentationNetworkStatus,
            string presentationResponderUrl,
            string method,
            string requestSize,
            string presentationHttpStatus,
            string contentType,
            string presentationResponseSize,
            string ocspResponseState)
        {
            presentation.UpdateStatus(
                presentationNetworkStatus,
                presentationResponderUrl,
                method,
                requestSize,
                presentationHttpStatus,
                contentType,
                presentationResponseSize,
                ocspResponseState);
        }

        private int ClampTimeoutSeconds()
        {
            if (settings.TimeoutSeconds < 1)
            {
                return 1;
            }

            if (settings.TimeoutSeconds > 60)
            {
                return 60;
            }

            return settings.TimeoutSeconds;
        }

        private int ClampMaximumResponseBytes()
        {
            int megabytes = settings.MaximumResponseSizeMegabytes;
            if (megabytes < 1)
            {
                megabytes = 1;
            }

            if (megabytes > 10)
            {
                megabytes = 10;
            }

            return megabytes * 1024 * 1024;
        }

        private void ResetOutputs()
        {
            OCSPResponseDerBase64 = "";
            HttpStatus = "";
            NetworkStatus = "NOT STARTED";
            ResponseSize = "";
            Detail = "";
        }

        private string Safe(string value)
        {
            return string.IsNullOrWhiteSpace(value) ? "-" : value.Trim();
        }

        public ISettings Settings { get { return settings; } }
        public UserControl Presentation { get { return presentation; } }

        public event StatusChangedEventHandler OnPluginStatusChanged;
        public event GuiLogNotificationEventHandler OnGuiLogNotificationOccured;
        public event PluginProgressChangedEventHandler OnPluginProgressChanged;
        public event PropertyChangedEventHandler PropertyChanged;

        public void Stop()
        {
            stopRequested = true;
            lock (requestLock)
            {
                if (activeRequest != null)
                {
                    activeRequest.Abort();
                }
            }
        }

        public void Initialize() { }
        public void Dispose() { Stop(); }
        public void PreExecution() { }
        public void PostExecution() { }

        private void OnPropertyChanged(string name)
        {
            if (PropertyChanged != null)
            {
                PropertyChanged(this, new PropertyChangedEventArgs(name));
            }
        }

        private class ResponseTooLargeException : IOException
        {
        }
    }
}
