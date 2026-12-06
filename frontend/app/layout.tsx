import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "Ethical Hacking AI — Web Security",
  description: "Understand, assess, and improve the security of websites you own.",
};

export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return <html lang="en"><body>{children}</body></html>;
}
