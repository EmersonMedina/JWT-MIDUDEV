import DBLocal from 'db-local'
import bcrypt from 'bcrypt'
import { SALT_ROUNDS } from './config.js'

const { Schema } = new DBLocal({
  path: './db'
})

const User = Schema('User', {
  _id: { type: String, required: true },
  username: { type: String, required: true },
  password: { type: String, required: true }
})

export class UserRepository {
  static async create (username, password) {
    Validation.username(username)
    Validation.password(password)

    //* 4. Asegurarnos que el usuario no exista
    const existingUser = User.findOne({ username })

    if (existingUser) {
      throw new Error('User already exists')
    }

    const id = crypto.randomUUID()
    // const hashedPassword = bcrypt.hashSync(password, SALT_ROUNDS) //* hashSync es sincrono por lo tanto bloquea el thread principal
    const hashedPassword = await bcrypt.hash(password, SALT_ROUNDS)

    User.create({ _id: id, username, password: hashedPassword }).save()
    return id
  }

  static async login ({
    username,
    password
  }) {
    Validation.username(username)
    Validation.password(password)

    const user = User.findOne({ username })
    if (!user) {
      throw new Error('Invalid user or password')
    }

    const isPasswordValid = await bcrypt.compare(password, user.password)

    if (!isPasswordValid) {
      throw new Error('Invalid user or password')
    }

    const { password: _, ...publicUser } = user

    return publicUser
  }
}

class Validation {
  static username (username) {
    if (!username) throw new Error('Username is required')
    if (typeof username !== 'string') throw new Error('Username must be a string')
    if (username.length < 3) throw new Error('Username must be at least 3 characters long')
  }

  static password (password) {
    if (!password) throw new Error('Password is required')
    if (typeof password !== 'string') throw new Error('Password must be a string')
    if (password.length < 6) throw new Error('Password must be at least 6 characters long')
  }
}
