// Intentionally vulnerable frontend JS for SAST testing.

// DOM XSS: unsanitized input written into innerHTML
function showMessage() {
  const params = new URLSearchParams(window.location.search);
  const msg = params.get("msg");
  document.getElementById("output").innerHTML = msg;
}

// eval on untrusted input
function runUserExpression(expr) {
  return eval(expr);
}

// document.write with untrusted data
function writeGreeting(name) {
  document.write("<p>Hello " + name + "</p>");
}

// Insecure randomness for a "security token"
function generateToken() {
  return Math.random().toString(36).substring(2);
}

// Hardcoded API key in client-side code
const API_KEY = "AIzaSyD-EXAMPLEFAKEKEYaaaaaaaaaaaaaaaaaaaaaa";

// Disabling TLS/cert validation-like pattern via fetch to http (mixed content)
function loadData() {
  fetch("http://internal-api.example.com/data?key=" + API_KEY)
    .then((r) => r.json())
    .then((data) => (document.getElementById("data").innerHTML = data.html));
}

// --- Reachable usage of vulnerable pinned npm dependencies (see package.json) ---
// Semgrep Supply Chain flags a CVE as "reachable" when the vulnerable
// function is actually invoked from application code, not just listed
// in the manifest/lockfile.

const _ = require("lodash");        // lodash@4.17.4     -> CVE-2018-3721 / CVE-2019-10744 (prototype pollution)
const $ = require("jquery");        // jquery@1.6.0      -> CVE-2011-4969 (XSS)
const parseArgs = require("minimist"); // minimist@0.0.8 -> CVE-2020-7598 (prototype pollution)
const axios = require("axios");     // axios@0.18.0      -> CVE-2019-10742 (DoS via large response)

function mergeUserSettings(userInput) {
  // Reachable call: lodash merge/template with attacker-controlled input
  // triggers the prototype-pollution-affected code path.
  const defaults = { theme: "light", role: "user" };
  return _.merge(defaults, JSON.parse(userInput));
}

function renderUserBio(bioHtml) {
  // Reachable call: jQuery .html() with unsanitized input on the
  // vulnerable jQuery 1.6.0 code path.
  $("#bio").html(bioHtml);
}

function parseCliLikeInput(rawArgs) {
  // Reachable call: minimist parsing untrusted argument-like input.
  return parseArgs(rawArgs.split(" "));
}

function fetchExternalReport(url) {
  // Reachable call: axios GET on a user-influenced URL with the
  // vulnerable 0.18.0 client.
  return axios.get(url);
}
