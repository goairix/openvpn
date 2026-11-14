import { createRoot } from 'react-dom/client'
import 'antd/dist/reset.css'
import './style.css'
import { App } from './app/App'

createRoot(document.getElementById('root')!).render(<App />)
