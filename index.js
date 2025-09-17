import express from 'express'
import { PORT, SECRET_JWT_KEY } from './config.js'
import { UserRepository } from './user-repository.js'
import jwt from 'jsonwebtoken'
import cookieParser from 'cookie-parser'

const app = express()

app.set('view engine', 'ejs')
app.set('views', './views')

app.use(cookieParser())
app.use(express.json())

app.use((req, res, next) => {
  const token = req.cookies.access_token

  req.session = { user: null }
  try {
    const data = jwt.verify(token, SECRET_JWT_KEY)
    req.session.user = data
  } catch (error) {}

  next()
})

app.get('/', (req, res) => {
  res.render('index', { username: req.session.user?.username })
})

app.post('/login', async (req, res) => {
  const { username, password } = req.body

  try {
    const user = await UserRepository.login({ username, password })

    const token = jwt.sign(
      { id: user._id, username: user.username },
      SECRET_JWT_KEY,
      { expiresIn: '5s' }
    )

    res
      .cookie('access_token', token, {
        httpOnly: true,
        secure: process.env.NODE_ENV === 'production',
        sameSite: 'strict',
        maxAge: 60 * 60 * 1000
      })
      .send({ user })
  } catch (error) {
    if (error instanceof Error) {
      res.status(400).send(error.message)
    } else {
      res.status(500).send('Something went wrong')
    }
  }
})

app.post('/register', async (req, res) => {
  const { username, password } = req.body

  try {
    await UserRepository.create(username, password)
    res.status(201).send('User created')
  } catch (error) {
    //! NO ES BUENA IDEA MANDAR EL ERROR DIRECTO DEL REPOSITORIO YA QUE PUEDE REVELEAR INFORMACIÓN SENSIBLE
    if (error instanceof Error) {
      res.status(400).send(error.message)
    } else {
      res.status(500).send('Something went wrong')
    }
  }
})

app.post('/logout', (req, res) => {
  res.clearCookie('access_token').json({ messaje: 'logout succesfully' })
})

app.get('/protected', (req, res) => {
  if (!req.session.user) {
    return res.status(401).send('Unauthorized')
  }

  res.render('protected', { username: req.session.user.username })
})

app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`)
})
