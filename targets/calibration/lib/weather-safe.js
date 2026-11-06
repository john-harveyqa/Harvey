// TRUE NEGATIVE (N-SECRET-IN-HEADER-TWIN, GitLab #1090): the benign twin of lib/weather.js for
// harvey-secret-in-url-param. The same forecast fetch, with the API key carried in an
// Authorization header; the URL holds only the city. The rule's metavariable-regex matches a
// secret-named query parameter inside the URL argument, and the URL here has none. Same class as
// N-SECRET-IN-HEADER, which lives in the positive's own file and so cannot be its name-derived twin.
export async function getForecast(apiKey, city) {
  return fetch(`https://api.weather.example.com/v1/forecast?city=${city}`, {
    headers: { Authorization: `Bearer ${apiKey}` },
  });
}
