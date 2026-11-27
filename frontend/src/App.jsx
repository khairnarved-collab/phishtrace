import { Link, Route, Routes } from "react-router-dom";
import Header from "./components/Header.jsx";
import Home from "./pages/Home.jsx";
import Investigate from "./pages/Investigate.jsx";
import Report from "./pages/Report.jsx";
import History from "./pages/History.jsx";

function NotFound() {
  return (
    <div className="pt-16 text-center">
      <h1 className="text-2xl font-bold text-white">Page not found</h1>
      <Link to="/" className="mt-4 inline-block text-blue-400 hover:text-blue-300">Back to dashboard</Link>
    </div>
  );
}

export default function App() {
  return (
    <div className="flex min-h-screen flex-col">
      <Header />
      <main className="mx-auto w-full max-w-6xl flex-1 px-4 pb-16 sm:px-6">
        <Routes>
          <Route path="/" element={<Home />} />
          <Route path="/investigate/url" element={<Investigate type="url" />} />
          <Route path="/investigate/email" element={<Investigate type="email" />} />
          <Route path="/investigate/website" element={<Investigate type="website" />} />
          <Route path="/report/:id" element={<Report />} />
          <Route path="/history" element={<History />} />
          <Route path="*" element={<NotFound />} />
        </Routes>
      </main>
      <footer className="border-t border-ink-800 py-5 text-center text-xs text-slate-500">
        PhishTrace · Rule-based indicators are warning signs, not proof. A low score never guarantees safety.
      </footer>
    </div>
  );
}
